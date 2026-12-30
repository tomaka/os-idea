use super::{Node, apply, plan};
use crate::scaleway::{Client, Config, Credentials, ObjectStorageRequest};
use core::{net::Ipv6Addr, time::Duration};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
};

/// Performs random sequences of deployments against a simulation of Scaleway where requests
/// randomly fail. The simulation panics if a request is invalid.
#[test]
fn random_deployments() {
    /// Everything that exists in the simulation. The objects are in the format of the API, with an
    /// additional `next` field containing the status that they are in the process of reaching.
    #[derive(Default)]
    struct State {
        servers: Vec<Value>,
        volumes: Vec<Value>,
        snapshots: Vec<Value>,
        ips: Vec<Value>,
        /// `Some` if the bucket exists. Contains the image, if any.
        bucket: Option<Option<Vec<u8>>>,
        /// One request out of this number fails. `0` if they never do.
        failure_rate: u32,
        next_id: u32,
    }

    let state = Arc::new(Mutex::new(State::default()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());

    let server_state = state.clone();
    thread::spawn(move || {
        for connection in listener.incoming() {
            let mut connection = BufReader::new(connection.unwrap());
            let mut request_line = String::new();
            connection.read_line(&mut request_line).unwrap();
            if request_line.is_empty() {
                continue;
            }
            let mut content_length = 0;
            loop {
                let mut header = String::new();
                connection.read_line(&mut header).unwrap();
                if header.trim().is_empty() {
                    break;
                }
                let (name, value) = header.split_once(':').unwrap();
                assert!(!name.eq_ignore_ascii_case("transfer-encoding"));
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = value.trim().parse::<usize>().unwrap();
                }
            }
            let mut body = vec![0; content_length];
            connection.read_exact(&mut body).unwrap();

            let mut request_line = request_line.split(' ');
            let method = request_line.next().unwrap();
            let target = request_line.next().unwrap();
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let path = path.split('/').skip(1).collect::<Vec<_>>();

            let mut state = server_state.lock().unwrap();
            let state = &mut *state;

            // A request that fails might nonetheless have been executed.
            let fails = state.failure_rate != 0 && rand::random_ratio(1, state.failure_rate);
            let (status, response) = if fails && rand::random() {
                (500, Value::Null)
            } else if let ["redshirt-project", object @ ..] = &*path {
                assert!(query.contains("X-Amz-Signature="));
                assert!(matches!(object, [] | [""] | [Client::OBJECT_NAME]));
                let is_object = object == [Client::OBJECT_NAME];
                match (method, is_object, &mut state.bucket) {
                    ("PUT", false, Some(_)) => (409, json!("BucketAlreadyOwnedByYou")),
                    ("PUT", false, bucket) => {
                        *bucket = Some(None);
                        (200, Value::Null)
                    }
                    ("DELETE", false, bucket) => match bucket.take() {
                        Some(content) => {
                            assert!(content.is_none());
                            (204, Value::Null)
                        }
                        None => (404, Value::Null),
                    },
                    (_, true, None) => (404, Value::Null),
                    ("PUT", true, Some(object)) => {
                        *object = Some(body);
                        (200, Value::Null)
                    }
                    ("HEAD", true, Some(object)) => {
                        (if object.is_some() { 200 } else { 404 }, Value::Null)
                    }
                    ("DELETE", true, Some(object)) => {
                        // The image must not be deleted while it is being imported.
                        assert!(
                            state
                                .snapshots
                                .iter()
                                .all(|s| s["status"] != "creating" || state.failure_rate != 0)
                        );
                        *object = None;
                        (204, Value::Null)
                    }
                    _ => panic!("{method} {target}"),
                }
            } else if let ["instance", "v1", "zones", "fr-par-1", "products", "servers"] = &*path {
                let types = if query.ends_with("&page=1") {
                    (0..100)
                        .map(|n| (format!("T{n}"), json!({ "arch": "x86_64" })))
                        .collect::<serde_json::Map<_, _>>()
                } else {
                    [("A", "x86_64"), ("B", "x86_64"), ("C", "arm64")]
                        .into_iter()
                        .map(|(name, arch)| (String::from(name), json!({ "arch": arch })))
                        .collect::<serde_json::Map<_, _>>()
                };
                (200, json!({ "servers": types }))
            } else if let ["ipam", "v1", "regions", "fr-par", "ips"] = &*path {
                assert!(query.contains("project_id=project&zonal=fr-par-1&page_size=100&page="));
                let page = query.rsplit('=').next().unwrap().parse::<usize>().unwrap();
                // Some unrelated addresses come first, in order to require several pages.
                let items = (0..150)
                    .map(|n| json!({ "id": "other", "address": if n % 2 == 0 { format!("10.1.0.{n}/32") } else { format!("2001:db8:1:{n}::/64") }, "resource": null }))
                    .chain(state.ips.iter().map(|ip| {
                        json!({
                            "id": ip["id"], "resource": ip["server"],
                            "address": ip["prefix"],
                        })
                    }))
                    .skip((page - 1) * 100)
                    .take(100)
                    .collect::<Vec<_>>();
                (200, json!({ "ips": items }))
            } else {
                let [product, "v1", "zones", "fr-par-1", path @ ..] = &*path else {
                    panic!("{method} {target}")
                };
                let body = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
                let list = match (*product, path[0]) {
                    ("instance", "servers") => &mut state.servers,
                    ("instance", "ips") => &mut state.ips,
                    ("block", "volumes") => &mut state.volumes,
                    ("block", "snapshots") => &mut state.snapshots,
                    _ => panic!("{method} {target}"),
                };

                // Make the objects randomly progress.
                for object in list.iter_mut() {
                    if !object["next"].is_null() && rand::random() {
                        let next = object["next"].take();
                        object[if *product == "instance" {
                            "state"
                        } else {
                            "status"
                        }] = next;
                    }
                }

                let position = path
                    .get(1)
                    .and_then(|id| list.iter().position(|o| o["id"] == *id));
                state.next_id += 1;
                let new_id = format!("id-{}", state.next_id);
                match (method, path, position) {
                    ("GET", [collection], _) => {
                        assert!(query.contains("project") && query.contains("=100&page="));
                        let page = query.rsplit('=').next().unwrap().parse::<usize>().unwrap();
                        let items = list
                            .iter()
                            .filter(|object| object["only_in_ipam"] != true)
                            .skip((page - 1) * 100)
                            .take(100)
                            .collect::<Vec<_>>();
                        (200, json!({ *collection: items }))
                    }
                    ("GET" | "DELETE", [_, _], None) => (404, Value::Null),
                    ("GET", ["servers", _], Some(position)) => {
                        (200, json!({ "server": list[position] }))
                    }
                    ("GET", [_, _], Some(position)) => (200, list[position].clone()),
                    ("POST", ["snapshots", "import-from-object-storage"], _) => {
                        assert_eq!(body["bucket"], "redshirt-project");
                        assert_eq!(body["key"], Client::OBJECT_NAME);
                        let image = state.bucket.as_ref().unwrap().as_ref().unwrap();
                        let snapshot = json!({
                            "id": new_id, "tags": body["tags"], "status": "creating",
                            "next": "available", "image": image,
                        });
                        list.push(snapshot.clone());
                        (200, snapshot)
                    }
                    ("POST", ["volumes"], _) => {
                        let snapshot_id = &body["from_snapshot"]["snapshot_id"];
                        let snapshot = state
                            .snapshots
                            .iter()
                            .find(|snapshot| snapshot["id"] == *snapshot_id)
                            .unwrap();
                        assert_eq!(snapshot["status"], "available");
                        let volume = json!({
                            "id": new_id, "tags": body["tags"], "status": "creating",
                            "next": "available", "image": snapshot["image"],
                            "parent_snapshot_id": snapshot_id,
                        });
                        state.volumes.push(volume.clone());
                        (200, volume)
                    }
                    ("POST", ["servers"], _) => {
                        let volume_id = &body["volumes"]["0"]["id"];
                        let volume = state
                            .volumes
                            .iter_mut()
                            .find(|volume| volume["id"] == *volume_id)
                            .unwrap();
                        assert_eq!(volume["status"], "available");
                        volume["status"] = json!("in_use");
                        let ip = state
                            .ips
                            .iter_mut()
                            .find(|ip| ip["id"] == body["public_ips"][0])
                            .unwrap();
                        assert!(ip["server"].is_null());
                        ip["server"] = json!({ "id": new_id, "name": body["name"] });
                        // The address of the Instance is derived from its MAC address.
                        let address = ip["prefix"]
                            .as_str()
                            .unwrap()
                            .replace("::/64", &format!(":dc00:ff:fe08:{:x}", state.next_id));
                        // Whether a prefix reserved through IPAM becomes visible isn't documented.
                        if rand::random() {
                            ip["only_in_ipam"] = json!(false);
                        }
                        let server = json!({
                            "id": new_id, "name": body["name"], "tags": body["tags"],
                            "state": "stopped", "commercial_type": body["commercial_type"],
                            "volumes": body["volumes"], "image": volume["image"],
                            "public_ips": [{ "id": ip["id"], "address": address }],
                        });
                        state.servers.push(server.clone());
                        (201, json!({ "server": server }))
                    }
                    ("POST", ["servers", _, "action"], Some(position)) => {
                        let server = &mut list[position];
                        let (from, through, to) = match body["action"].as_str().unwrap() {
                            "poweron" => ("stopped", "starting", "running"),
                            "poweroff" => ("running", "stopping", "stopped"),
                            action => panic!("{action}"),
                        };
                        assert!(server["state"].as_str().unwrap().starts_with(from));
                        assert_ne!(server["tags"], json!([]));
                        server["state"] = json!(through);
                        server["next"] = json!(to);
                        (202, json!({ "task": {} }))
                    }
                    ("DELETE", [collection, _], Some(position)) => {
                        let object = list.remove(position);
                        assert_ne!(object["tags"], json!([]));
                        match *collection {
                            "servers" => {
                                assert_eq!(object["state"], "stopped");
                                for ip in &mut state.ips {
                                    if ip["server"]["id"] == object["id"] {
                                        ip["server"] = Value::Null;
                                    }
                                }
                                for volume in &mut state.volumes {
                                    if volume["id"] == object["volumes"]["0"]["id"] {
                                        volume["next"] = json!("available");
                                    }
                                }
                            }
                            "volumes" => assert_eq!(object["status"], "available"),
                            "snapshots" => {
                                assert_eq!(object["status"], "available");
                                assert!(
                                    state
                                        .volumes
                                        .iter()
                                        .all(|v| v["parent_snapshot_id"] != object["id"])
                                );
                            }
                            _ => panic!("{method} {target}"),
                        }
                        (204, Value::Null)
                    }
                    _ => panic!("{method} {target}"),
                }
            };

            let status = if fails { 500 } else { status };
            let response = if response.is_null() || method == "HEAD" {
                String::new()
            } else {
                response.to_string()
            };
            write!(
                connection.get_mut(),
                "HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                response.len()
            )
            .unwrap();
        }
    });

    let client = Client::new(Config {
        credentials: Credentials {
            access_key: String::from("access"),
            secret_key: String::from("secret"),
            project_id: String::from("project"),
        },
        api_url: url.clone(),
        object_storage_url: url,
        region: String::from("fr-par"),
        zone: String::from("fr-par-1"),
        poll_interval: Duration::ZERO,
    })
    .unwrap();
    let directory = tempfile::tempdir().unwrap();

    for (instance_type, is_valid) in [("T5", true), ("B", true), ("C", false), ("D", false)] {
        assert_eq!(client.check_instance_type(instance_type).is_ok(), is_valid);
    }

    for _ in 0..6 {
        // Instances and volumes that don't belong to the deployment.
        let unrelated = (0..rand::random_range(0..150))
            .map(|n| json!({ "id": format!("unrelated-{n}"), "name": "unrelated", "tags": [], "state": "running", "status": "in_use" }))
            .collect::<Vec<_>>();
        *state.lock().unwrap() = State {
            servers: unrelated.clone(),
            volumes: unrelated.clone(),
            ips: (0..5)
                .map(|n| json!({ "id": format!("ip-{n}"), "address": null, "prefix": format!("2001:db8:0:{n}::/64"), "project": "project", "server": null, "only_in_ipam": rand::random::<bool>() }))
                .collect::<Vec<_>>(),
            ..State::default()
        };

        for _ in 0..10 {
            // An empty list of nodes is the equivalent of `bootnodes-destroy-scaleway`.
            let nodes = (0..5)
                .filter(|_| rand::random())
                .map(|n| {
                    // The number of possible images is low, so that some don't change.
                    let image_path = directory.path().join(format!("{n}"));
                    fs::write(&image_path, [n, rand::random_range(0..3)]).unwrap();
                    Node {
                        ip: Ipv6Addr::new(0x2001, 0xdb8, 0, n.into(), 0, 0, 0, 1),
                        image_path,
                    }
                })
                .collect::<Vec<_>>();
            let instance_type = if rand::random_ratio(1, 5) { "A" } else { "B" };

            let failure_rate = if rand::random() { 0 } else { 30 };
            {
                let mut state = state.lock().unwrap();
                state.failure_rate = failure_rate;
                for server in &mut state.servers {
                    if server["tags"] != json!([])
                        && server["state"] == "running"
                        && rand::random_ratio(1, 5)
                    {
                        server["state"] = json!("stopped in place");
                        if rand::random() {
                            // Someone else is starting it at the same time.
                            server["next"] = json!("running");
                        }
                    }
                }
            }

            for attempt in 0.. {
                assert!(attempt < 1000);
                if plan(&client, instance_type, &nodes)
                    .and_then(|plan| apply(&client, plan))
                    .is_ok()
                {
                    break;
                }
                assert_ne!(failure_rate, 0);
            }
            state.lock().unwrap().failure_rate = 0;
            // What happened after a request that was executed but reported as failed isn't waited
            // for by the previous loop.
            while !plan(&client, instance_type, &nodes).unwrap().is_empty() {
                assert_ne!(failure_rate, 0);
                apply(&client, plan(&client, instance_type, &nodes).unwrap()).unwrap();
            }

            let state = state.lock().unwrap();
            assert_eq!(state.servers.len(), unrelated.len() + nodes.len());
            assert_eq!(state.volumes.len(), unrelated.len() + nodes.len());
            assert_eq!(state.snapshots.len(), nodes.len());
            assert_eq!(state.ips.len(), 5);
            assert!(!matches!(state.bucket, Some(Some(_))));
            for node in &nodes {
                let server = state
                    .servers
                    .iter()
                    .find(|server| {
                        server["public_ips"][0]["id"] == format!("ip-{}", node.ip.segments()[3])
                    })
                    .unwrap();
                assert!(matches!(
                    server["state"].as_str(),
                    Some("running" | "starting")
                ));
                assert_eq!(server["commercial_type"], instance_type);
                assert_eq!(server["image"], json!(fs::read(&node.image_path).unwrap()));
            }
        }

        // Address that isn't reserved, and address used by something else than a bootstrap node.
        apply(&client, plan(&client, "A", &[]).unwrap()).unwrap();
        state.lock().unwrap().ips[0]["server"] = json!({ "id": "unrelated", "name": "unrelated" });
        for prefix in [200, 0] {
            fs::write(directory.path().join("0"), []).unwrap();
            let nodes = [Node {
                ip: Ipv6Addr::new(0x2001, 0xdb8, 0, prefix, 0, 0, 0, 1),
                image_path: directory.path().join("0"),
            }];
            assert!(plan(&client, "A", &nodes).is_err());
        }
        client
            .object_storage(ObjectStorageRequest::DeleteBucket)
            .unwrap();
        assert!(state.lock().unwrap().bucket.is_none());
    }
}
