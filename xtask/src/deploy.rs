//! Runs the bootstrap nodes on Scaleway.
//!
//! Each node is made of an Instance, of the volume that this Instance boots from, and of the
//! snapshot that this volume was created from. All of them have the `redshirt-bootstrap` tag, and
//! nothing without this tag is ever modified. No state is stored anywhere else than on Scaleway,
//! which means that a deployment that was interrupted can be resumed from any machine.
//!
//! Importing an image as a snapshot requires uploading it to a bucket first. As the image contains
//! the private key of the node, it is deleted from the bucket as soon as it has been imported.
//!
//! The IP addresses are neither reserved nor released. What is reserved is a /64 prefix, which is
//! entirely routed to the Instance that it is attached to. Scaleway expects each Instance to use the
//! address of this prefix that is derived from its MAC address, which is different for each
//! Instance. As the address of a node must never change, the image of the node is instead
//! responsible for configuring the address, which can be any address of the prefix.

use crate::scaleway::{Client, ObjectStorageRequest, Product, has_tag, is_prefix_of};
use core::{fmt, net::Ipv6Addr};
use serde_json::json;
use std::{fs, path::PathBuf};

#[cfg(test)]
mod tests;

/// Node that must be running after the deployment.
#[derive(Debug, Clone)]
pub struct Node {
    /// IP address of the node. The /64 prefix that contains it must be reserved.
    pub ip: Ipv6Addr,
    /// Path to the disk image of the node, in the qcow2 format. The system that it contains must
    /// configure `ip` by itself.
    pub image_path: PathBuf,
}

/// Differences between what is running and what must be running. See [`plan`].
///
/// The implementation of `Display` describes the changes to a human, one per line. The images are
/// identified by their hash, so two plans that have the same description do the same thing.
#[derive(Debug)]
pub struct Plan {
    /// In the order in which they will be performed.
    changes: Vec<Change>,
    /// `true` if an interrupted deployment has left something behind.
    leftovers: bool,
}

/// See [`Plan::changes`].
#[derive(Debug)]
enum Change {
    /// The Instance exists and is up to date, but isn't running.
    Start { ip: Ipv6Addr, server_id: String },
    /// Create a node, after having deleted the Instances in `replaced_servers`.
    Create {
        ip: Ipv6Addr,
        /// Identifier of the prefix that contains the IP address.
        ip_id: String,
        image_path: PathBuf,
        /// See [`image_tag`].
        image_tag: String,
        instance_type: String,
        replaced_servers: Vec<String>,
    },
    /// Delete an Instance that isn't in the list of nodes.
    Remove { name: String, server_id: String },
}

impl Plan {
    /// Returns `true` if there is nothing to do.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty() && !self.leftovers
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for change in &self.changes {
            match change {
                Change::Start { ip, .. } => writeln!(f, "- Start {ip}, which is stopped.")?,
                Change::Create {
                    ip,
                    image_tag,
                    instance_type,
                    replaced_servers,
                    ..
                } => {
                    let verb = if replaced_servers.is_empty() {
                        "Create"
                    } else {
                        "Replace"
                    };
                    writeln!(f, "- {verb} {ip} ({instance_type}, {image_tag}).")?;
                }
                Change::Remove { name, .. } => writeln!(f, "- Remove {name}.")?,
            }
        }
        if self.leftovers {
            writeln!(f, "- Clean up after a deployment that was interrupted.")?;
        }
        Ok(())
    }
}

/// Compares what is running with the given nodes. Doesn't modify anything.
///
/// The IP addresses of the nodes must all be in different /64 prefixes.
pub fn plan(client: &Client, instance_type: &str, nodes: &[Node]) -> Result<Plan, String> {
    let servers =
        client.list_unordered(Product::Instance, "servers", Some("redshirt-bootstrap"))?;
    let reserved_ips = client.list_unordered(Product::Instance, "ips", None)?;
    let mut changes = Vec::new();
    let mut remaining_servers = servers.iter().collect::<Vec<_>>();

    for node in nodes {
        let ip = node.ip;
        // A prefix that was reserved through IPAM is absent from the API of the Instances, at least
        // until it is attached to one. Its identifier is the same in both.
        let reserved_ip = reserved_ips
            .iter()
            .find(|reserved_ip| is_prefix_of(&reserved_ip["prefix"], ip));
        let (ip_id, attached_to) = match reserved_ip {
            Some(ip_object) => (string_field(ip_object, "id")?, ip_object["server"].clone()),
            None => {
                let Some(mut ip_object) = client.find_ipam_prefix(ip)? else {
                    return Err(format!(
                        "the /64 prefix of the IP address {ip} isn't reserved in this zone of the \
                         project"
                    ));
                };
                (
                    string_field(&ip_object, "id")?,
                    ip_object["resource"].take(),
                )
            }
        };
        // The Instances are the reference, as the format of `attached_to` depends on the API. Their
        // list of addresses contains the one derived from the MAC address, rather than the prefix.
        let attached_server = servers.iter().find(|server| {
            server["public_ips"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|address| address["address"].as_str()?.parse::<Ipv6Addr>().ok())
                .any(|address| address.segments()[..4] == ip.segments()[..4])
        });
        if !attached_to.is_null() && attached_server.is_none() {
            return Err(format!(
                "the prefix of the IP address {ip} is attached to {}, which isn't a bootstrap node",
                attached_to["name"]
            ));
        }

        let mut hasher = blake3::Hasher::new();
        fs::File::open(&node.image_path)
            .and_then(|file| hasher.update_reader(file).map(|_| ()))
            .map_err(|err| format!("failed to read {}: {err}", node.image_path.display()))?;
        let image_tag = format!("image={}", hasher.finalize().to_hex());

        let (node_servers, other_servers) = remaining_servers
            .into_iter()
            .partition::<Vec<_>, _>(|server| has_tag(server, &format!("ip={ip}")));
        remaining_servers = other_servers;

        match node_servers.as_slice() {
            [server]
                if has_tag(server, &image_tag)
                    && server["commercial_type"] == instance_type
                    && attached_server.is_some_and(|s| s["id"] == server["id"]) =>
            {
                if !matches!(server["state"].as_str(), Some("running" | "starting")) {
                    changes.push(Change::Start {
                        ip,
                        server_id: string_field(server, "id")?,
                    });
                }
            }
            _ => changes.push(Change::Create {
                ip,
                ip_id,
                image_path: node.image_path.clone(),
                image_tag,
                instance_type: String::from(instance_type),
                replaced_servers: node_servers
                    .into_iter()
                    .map(|server| string_field(server, "id"))
                    .collect::<Result<Vec<_>, _>>()?,
            }),
        }
    }

    // The new nodes are created before the old ones are removed, so that there are always as many
    // nodes as possible.
    for server in remaining_servers {
        changes.push(Change::Remove {
            name: string_field(server, "name")?,
            server_id: string_field(server, "id")?,
        });
    }

    let (volumes, snapshots) = list_leftovers(client)?;
    Ok(Plan {
        changes,
        leftovers: !volumes.is_empty() || !snapshots.is_empty() || client.object_exists()?,
    })
}

/// Performs the changes found by [`plan`]. Prints the progress on the standard output.
///
/// The nodes are modified one after the other, and this stops at the first error. In that case,
/// [`plan`] then [`apply`] must be called again in order to finish the deployment.
pub fn apply(client: &Client, plan: Plan) -> Result<(), String> {
    for change in plan.changes {
        match change {
            Change::Start { ip, server_id } => {
                println!("{ip}: starting");
                start_server(client, &server_id)?;
            }
            Change::Remove { name, server_id } => {
                println!("{name}: removing");
                delete_server(client, &server_id)?;
            }
            Change::Create {
                ip,
                ip_id,
                image_path,
                image_tag,
                instance_type,
                replaced_servers,
            } => {
                // Colons aren't valid in host names, which Scaleway derives from the names.
                let name = format!("redshirt-{ip}").replace(':', "-");
                let tags = json!(["redshirt-bootstrap", format!("ip={ip}"), image_tag]);

                println!("{ip}: uploading the image");
                client.object_storage(ObjectStorageRequest::CreateBucket)?;
                client.object_storage(ObjectStorageRequest::PutObject(&image_path))?;

                println!("{ip}: importing the image");
                let snapshot = client
                    .post(
                        Product::Block,
                        "snapshots/import-from-object-storage",
                        &json!({
                            "bucket": client.bucket_name(),
                            "key": Client::OBJECT_NAME,
                            "name": name,
                            "project_id": client.project_id(),
                            "tags": tags,
                        }),
                    )
                    .and_then(|snapshot| string_field(&snapshot, "id"))
                    .and_then(|id| {
                        client.wait_for_status(
                            Product::Block,
                            &format!("snapshots/{id}"),
                            "/status",
                            &["available"],
                        )?;
                        Ok(id)
                    });
                // This is done even if the import has failed, as the image contains a private key.
                client.object_storage(ObjectStorageRequest::DeleteObject)?;
                let snapshot_id = snapshot?;

                println!("{ip}: creating the disk");
                let volume = client.post(
                    Product::Block,
                    "volumes",
                    &json!({
                        "name": name,
                        "project_id": client.project_id(),
                        "perf_iops": 5000,
                        "from_snapshot": { "snapshot_id": snapshot_id },
                        "tags": tags,
                    }),
                )?;
                let volume_id = string_field(&volume, "id")?;
                client.wait_for_status(
                    Product::Block,
                    &format!("volumes/{volume_id}"),
                    "/status",
                    &["available"],
                )?;

                // The previous Instance is kept for as long as possible, in order to minimize the
                // time during which the node isn't running.
                for server_id in replaced_servers {
                    println!("{ip}: deleting the previous Instance");
                    delete_server(client, &server_id)?;
                }

                println!("{ip}: starting");
                let server = client.post(
                    Product::Instance,
                    "servers",
                    &json!({
                        "name": name,
                        "commercial_type": instance_type,
                        "project": client.project_id(),
                        "dynamic_ip_required": false,
                        "public_ips": [ip_id],
                        "boot_type": "local",
                        "volumes": {
                            "0": { "id": volume_id, "volume_type": "sbs_volume" },
                        },
                        "tags": tags,
                    }),
                )?;
                start_server(client, &string_field(&server["server"], "id")?)?;
            }
        }
    }

    // This includes the disks of the Instances that have been deleted above.
    println!("deleting the unused disks and images");
    client.object_storage(ObjectStorageRequest::DeleteObject)?;
    let (volumes, _) = list_leftovers(client)?;
    for id in volumes {
        // The volume might be in the process of being detached.
        let path = format!("volumes/{id}");
        client.wait_for_status(Product::Block, &path, "/status", &["available", "error"])?;
        client.delete(Product::Block, &path)?;
    }
    // A snapshot only becomes unused once the volumes created from it have been deleted.
    let (_, snapshots) = list_leftovers(client)?;
    for id in snapshots {
        let path = format!("snapshots/{id}");
        client.wait_for_status(Product::Block, &path, "/status", &["available", "error"])?;
        client.delete(Product::Block, &path)?;
    }
    Ok(())
}

/// Returns the identifiers of the volumes that aren't attached to any node, and of the snapshots
/// that none of the volumes attached to a node was created from.
fn list_leftovers(client: &Client) -> Result<(Vec<String>, Vec<String>), String> {
    // The servers are listed last. Volumes that get attached in the meanwhile thus aren't
    // considered as leftovers.
    let snapshots =
        client.list_unordered(Product::Block, "snapshots", Some("redshirt-bootstrap"))?;
    let volumes = client.list_unordered(Product::Block, "volumes", Some("redshirt-bootstrap"))?;
    let servers =
        client.list_unordered(Product::Instance, "servers", Some("redshirt-bootstrap"))?;

    let (used_volumes, unused_volumes) = volumes.iter().partition::<Vec<_>, _>(|volume| {
        servers
            .iter()
            .filter_map(|server| server["volumes"].as_object())
            .flat_map(|volumes| volumes.values())
            .any(|v| v["id"] == volume["id"])
    });
    Ok((
        unused_volumes
            .into_iter()
            .map(|volume| string_field(volume, "id"))
            .collect::<Result<Vec<_>, _>>()?,
        snapshots
            .iter()
            .filter(|snapshot| {
                !used_volumes
                    .iter()
                    .any(|volume| volume["parent_snapshot_id"] == snapshot["id"])
            })
            .map(|snapshot| string_field(snapshot, "id"))
            .collect::<Result<Vec<_>, _>>()?,
    ))
}

/// Starts an Instance and waits until it is running.
fn start_server(client: &Client, server_id: &str) -> Result<(), String> {
    let path = format!("servers/{server_id}");
    // The Instance might be in the process of being created or stopped, or might have been started
    // by something else in the meantime.
    let server = client.wait_for_status(
        Product::Instance,
        &path,
        "/server/state",
        &["running", "stopped", "stopped in place"],
    )?;
    if server.is_some_and(|server| server["server"]["state"] == "running") {
        return Ok(());
    }
    client.post(
        Product::Instance,
        &format!("{path}/action"),
        &json!({ "action": "poweron" }),
    )?;
    client
        .wait_for_status(Product::Instance, &path, "/server/state", &["running"])?
        .ok_or_else(|| format!("the Instance {server_id} has been deleted while starting"))?;
    Ok(())
}

/// Stops and deletes an Instance. Its volumes and its IP address aren't deleted.
fn delete_server(client: &Client, server_id: &str) -> Result<(), String> {
    let path = format!("servers/{server_id}");
    let server = client.wait_for_status(
        Product::Instance,
        &path,
        "/server/state",
        &["running", "stopped", "stopped in place"],
    )?;
    let Some(server) = server else {
        return Ok(());
    };
    if server["server"]["state"] == "stopped in place" {
        // An Instance in this state can't be stopped completely without being started first.
        start_server(client, server_id)?;
    }
    if server["server"]["state"] != "stopped" {
        client.post(
            Product::Instance,
            &format!("{path}/action"),
            &json!({ "action": "poweroff" }),
        )?;
        client.wait_for_status(Product::Instance, &path, "/server/state", &["stopped"])?;
    }
    client.delete(Product::Instance, &path)
}

/// Returns the value of a field that must be a string, in an object returned by the API.
fn string_field(object: &serde_json::Value, field: &str) -> Result<String, String> {
    object[field]
        .as_str()
        .map(String::from)
        .ok_or_else(|| format!("Scaleway has returned an object without `{field}`"))
}
