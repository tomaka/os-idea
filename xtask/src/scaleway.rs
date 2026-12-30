//! Client for the parts of the APIs of Scaleway that [`crate::deploy`] uses.
//!
//! See <https://www.scaleway.com/en/developers/api/>.

use core::{fmt, net::Ipv6Addr, time::Duration};
use std::{fs, path::Path, thread, time::Instant};

/// Identifies the project that contains everything, and gives access to it.
#[derive(Clone)]
pub struct Credentials {
    /// Identifier of the API key.
    pub access_key: String,
    /// Secret part of the API key.
    pub secret_key: String,
    /// UUID of the project.
    pub project_id: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials").finish_non_exhaustive()
    }
}

/// Parses a TOML document containing the `access_key`, `secret_key`, and `project_id` strings.
///
/// If the document is invalid, returns a human-readable error message, which never contains any of
/// the values.
pub fn parse_credentials(source: &str) -> Result<Credentials, String> {
    // The error is not included in the message, as it would show the line that contains the error.
    let Ok(document) = toml_edit::Document::parse(source) else {
        return Err(String::from("not a valid TOML document"));
    };
    if let Some((field, _)) = document
        .iter()
        .find(|(field, _)| !matches!(*field, "access_key" | "secret_key" | "project_id"))
    {
        return Err(format!("unknown field `{field}`"));
    }

    let [access_key, secret_key, project_id] =
        ["access_key", "secret_key", "project_id"].map(|field| {
            match document.get(field).and_then(|value| value.as_str()) {
                Some(value) if !value.is_empty() => Ok(String::from(value)),
                _ => Err(format!("`{field}` is missing, or isn't a non-empty string")),
            }
        });
    Ok(Credentials {
        access_key: access_key?,
        secret_key: secret_key?,
        project_id: project_id?,
    })
}

/// Configuration of a [`Client`].
#[derive(Debug, Clone)]
pub struct Config {
    /// See [`Credentials`].
    pub credentials: Credentials,
    /// URL of the main API, without a trailing `/`.
    pub api_url: String,
    /// URL of the Object Storage of the region that contains [`Config::zone`].
    pub object_storage_url: String,
    /// Region that contains [`Config::zone`], such as `fr-par`.
    pub region: String,
    /// Zone that contains everything, such as `fr-par-1`.
    pub zone: String,
    /// How long to wait between two checks of whether an operation has finished.
    pub poll_interval: Duration,
}

/// See [the module-level documentation](self).
#[derive(Debug)]
pub struct Client {
    config: Config,
    agent: ureq::Agent,
    /// Bucket that contains the images while they are being imported.
    bucket: rusty_s3::Bucket,
    bucket_credentials: rusty_s3::Credentials,
}

/// Product of Scaleway that has its own API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Product {
    /// Virtual machines and the IP addresses that are specific to them.
    Instance,
    /// IP addresses that can be used by any product. Its API covers the whole region rather than a
    /// single zone.
    Ipam,
    /// Volumes and snapshots.
    Block,
}

/// See [`Client::object_storage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectStorageRequest<'a> {
    /// Creates the bucket. Succeeds if it already exists.
    CreateBucket,
    /// Deletes the bucket, which must be empty. Succeeds if it doesn't exist.
    DeleteBucket,
    /// Uploads the file with the given path.
    PutObject(&'a Path),
    /// Deletes the object. Succeeds if it doesn't exist.
    DeleteObject,
}

impl Client {
    /// Name of the only object of the bucket.
    pub const OBJECT_NAME: &'static str = "image.qcow2";

    /// Initializes the client. Doesn't perform any request.
    ///
    /// If the configuration is invalid, returns a human-readable error message.
    pub fn new(config: Config) -> Result<Client, String> {
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .timeout_connect(Some(Duration::from_secs(30)))
                .build(),
        );
        let bucket = rusty_s3::Bucket::new(
            config
                .object_storage_url
                .parse()
                .map_err(|err| format!("invalid Object Storage URL: {err}"))?,
            rusty_s3::UrlStyle::Path,
            // The names of the buckets are shared between all the users of Scaleway.
            format!("redshirt-{}", config.credentials.project_id),
            config.region.clone(),
        )
        .map_err(|err| format!("invalid Object Storage bucket: {err}"))?;
        let bucket_credentials = rusty_s3::Credentials::new(
            config.credentials.access_key.clone(),
            config.credentials.secret_key.clone(),
        );
        Ok(Client {
            config,
            agent,
            bucket,
            bucket_credentials,
        })
    }

    /// Returns the UUID of the project that contains everything.
    #[inline]
    pub fn project_id(&self) -> &str {
        &self.config.credentials.project_id
    }

    /// Returns the name of the bucket that the [`ObjectStorageRequest`]s apply to.
    #[inline]
    pub fn bucket_name(&self) -> &str {
        self.bucket.name()
    }

    /// Performs a `GET` request. Returns `None` if the object doesn't exist or isn't accessible, as
    /// the API doesn't always distinguish the two.
    pub fn get(&self, product: Product, path: &str) -> Result<Option<serde_json::Value>, String> {
        self.request(product, "GET", path, None)
    }

    /// Performs a `POST` request, and returns the body of the response.
    pub fn post(
        &self,
        product: Product,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.request(product, "POST", path, Some(body))?
            .ok_or_else(|| format!("POST {path}: not found"))
    }

    /// Performs a `DELETE` request. Succeeds if the object doesn't exist.
    pub fn delete(&self, product: Product, path: &str) -> Result<(), String> {
        self.request(product, "DELETE", path, None)?;
        Ok(())
    }

    /// Returns an error if no x86-64 Instance of the given type can be created in the zone.
    pub fn check_instance_type(&self, instance_type: &str) -> Result<(), String> {
        for page in 1.. {
            let path = format!("products/servers?per_page=100&page={page}");
            let response = self
                .get(Product::Instance, &path)?
                .ok_or_else(|| format!("GET {path}: not found or access denied"))?;
            let Some(types) = response["servers"].as_object() else {
                return Err(format!("GET {path}: unexpected response"));
            };
            match types.get(instance_type).map(|ty| &ty["arch"]) {
                Some(arch) if arch == "x86_64" => return Ok(()),
                Some(arch) => {
                    return Err(format!(
                        "the architecture of `{instance_type}` is {arch} rather than \"x86_64\""
                    ));
                }
                None if types.len() < 100 => break,
                None => {}
            }
        }
        Err(format!(
            "there is no Instance type named `{instance_type}` in the zone {}",
            self.config.zone
        ))
    }

    /// Finds the /64 prefix that contains the given address among the ones of the project that have
    /// been reserved through [`Product::Ipam`], and that can be used in the zone. This is the kind of
    /// prefix that the console of Scaleway reserves.
    pub fn find_ipam_prefix(&self, ip: Ipv6Addr) -> Result<Option<serde_json::Value>, String> {
        for page in 1.. {
            let path = format!(
                "ips?project_id={}&zonal={}&page_size=100&page={page}",
                self.project_id(),
                self.config.zone
            );
            let response = self.get(Product::Ipam, &path)?.ok_or_else(|| {
                String::from("the API key isn't allowed to read the IP addresses of IPAM")
            })?;
            let Some(items) = response["ips"].as_array() else {
                return Err(format!("GET {path}: unexpected response"));
            };
            if let Some(item) = items.iter().find(|item| is_prefix_of(&item["address"], ip)) {
                return Ok(Some(item.clone()));
            }
            if items.len() < 100 {
                break;
            }
        }
        Ok(None)
    }

    /// Returns all the objects of the project, or only the ones that have the given tag if there is
    /// one.
    ///
    /// `collection` is both the name of the collection in the path and in the response, such as
    /// `servers`.
    pub fn list_unordered(
        &self,
        product: Product,
        collection: &str,
        tag: Option<&str>,
    ) -> Result<Vec<serde_json::Value>, String> {
        let (project_param, page_size_param) = match product {
            Product::Instance => ("project", "per_page"),
            Product::Block | Product::Ipam => ("project_id", "page_size"),
        };
        let mut list = Vec::new();
        for page in 1.. {
            let path = format!(
                "{collection}?{project_param}={}&{page_size_param}=100&page={page}",
                self.project_id()
            );
            let response = self
                .get(product, &path)?
                .ok_or_else(|| format!("GET {path}: not found or access denied"))?;
            let Some(items) = response[collection].as_array() else {
                return Err(format!("GET {path}: unexpected response"));
            };
            list.extend(
                items
                    .iter()
                    .filter(|item| tag.is_none_or(|tag| has_tag(item, tag)))
                    .cloned(),
            );
            if items.len() < 100 {
                break;
            }
        }
        Ok(list)
    }

    /// Waits until the status of an object is one of `wanted`, and returns this object. Returns
    /// `None` if the object doesn't exist.
    ///
    /// `status` is a JSON pointer to the status in the response.
    pub fn wait_for_status(
        &self,
        product: Product,
        path: &str,
        status: &str,
        wanted: &[&str],
    ) -> Result<Option<serde_json::Value>, String> {
        let start = Instant::now();
        loop {
            let Some(object) = self.get(product, path)? else {
                return Ok(None);
            };
            let Some(current) = object.pointer(status).and_then(|status| status.as_str()) else {
                return Err(format!("GET {path}: unexpected response"));
            };
            if wanted.contains(&current) {
                return Ok(Some(object));
            }
            if matches!(current, "error" | "locked") {
                return Err(format!("{path} has the status `{current}`"));
            }
            if start.elapsed() >= Duration::from_secs(30 * 60) {
                return Err(format!(
                    "{path} still has the status `{current}` after 30 minutes"
                ));
            }
            thread::sleep(self.config.poll_interval);
        }
    }

    /// Returns `true` if the object exists in the bucket.
    pub fn object_exists(&self) -> Result<bool, String> {
        let url = rusty_s3::S3Action::sign(
            &self
                .bucket
                .head_object(Some(&self.bucket_credentials), Self::OBJECT_NAME),
            Duration::from_secs(3600),
        );
        let response = self
            .agent
            .head(url.as_str())
            .call()
            .map_err(|err| format!("failed to access the bucket: {err}"))?;
        match response.status().as_u16() {
            200 => Ok(true),
            404 => Ok(false),
            status => Err(format!(
                "failed to access the bucket {}: HTTP status {status}",
                self.bucket_name()
            )),
        }
    }

    /// Modifies the bucket or its content.
    pub fn object_storage(&self, request: ObjectStorageRequest<'_>) -> Result<(), String> {
        // Uploading an image can take a long time, but the signature only needs to be valid when
        // the request starts.
        let expiration = Duration::from_secs(3600);
        let credentials = Some(&self.bucket_credentials);
        let (action, result) = match request {
            ObjectStorageRequest::CreateBucket => {
                let action = self.bucket.create_bucket(&self.bucket_credentials);
                let url = rusty_s3::S3Action::sign(&action, expiration);
                ("create the bucket", self.agent.put(url.as_str()).send(""))
            }
            ObjectStorageRequest::DeleteBucket => {
                let action = self.bucket.delete_bucket(&self.bucket_credentials);
                let url = rusty_s3::S3Action::sign(&action, expiration);
                ("delete the bucket", self.agent.delete(url.as_str()).call())
            }
            ObjectStorageRequest::PutObject(path) => {
                let file = fs::File::open(path)
                    .map_err(|err| format!("failed to open {}: {err}", path.display()))?;
                let size = file
                    .metadata()
                    .map_err(|err| format!("failed to open {}: {err}", path.display()))?
                    .len();
                let action = self.bucket.put_object(credentials, Self::OBJECT_NAME);
                let url = rusty_s3::S3Action::sign(&action, expiration);
                (
                    "upload the image",
                    self.agent
                        .put(url.as_str())
                        .header("Content-Length", size)
                        .send(file),
                )
            }
            ObjectStorageRequest::DeleteObject => {
                let action = self.bucket.delete_object(credentials, Self::OBJECT_NAME);
                let url = rusty_s3::S3Action::sign(&action, expiration);
                ("delete the image", self.agent.delete(url.as_str()).call())
            }
        };

        let mut response = result.map_err(|err| format!("failed to {action}: {err}"))?;
        let status = response.status();
        let body = response.body_mut().read_to_string().unwrap_or_default();
        let already_done = match request {
            ObjectStorageRequest::CreateBucket => body.contains("BucketAlreadyOwnedByYou"),
            ObjectStorageRequest::PutObject(_) => false,
            ObjectStorageRequest::DeleteBucket | ObjectStorageRequest::DeleteObject => {
                status == ureq::http::StatusCode::NOT_FOUND
            }
        };
        if status.is_success() || already_done {
            Ok(())
        } else {
            Err(format!(
                "failed to {action} in {}: HTTP status {status}: {body}",
                self.bucket_name()
            ))
        }
    }

    /// Performs a request, and returns the body of the response, or `None` if the object doesn't
    /// exist or, for `GET`, isn't accessible. `path` is relative to the zone, or to the region for
    /// [`Product::Ipam`].
    fn request(
        &self,
        product: Product,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<Option<serde_json::Value>, String> {
        let zone = &self.config.zone;
        let base = match product {
            Product::Instance => format!("instance/v1/zones/{zone}"),
            Product::Block => format!("block/v1/zones/{zone}"),
            Product::Ipam => format!("ipam/v1/regions/{}", self.config.region),
        };
        let url = format!("{}/{base}/{path}", self.config.api_url);

        let mut num_retries = 0;
        loop {
            let request = ureq::http::Request::builder()
                .method(method)
                .uri(&url)
                .header("X-Auth-Token", &self.config.credentials.secret_key)
                .header("Content-Type", "application/json")
                .body(body.map_or(String::new(), |body| body.to_string()))
                .map_err(|err| format!("{method} {path}: {err}"))?;
            let request = self
                .agent
                .configure_request(request)
                .timeout_global(Some(Duration::from_secs(120)))
                .allow_non_standard_methods(true)
                .build();
            let result = match self.agent.run(request) {
                Ok(mut response) => response
                    .body_mut()
                    .read_to_string()
                    .map(|body| (response.status(), body)),
                Err(err) => Err(err),
            };

            // Requests other than `GET` might have been executed even if they appear to have
            // failed, and thus aren't retried.
            let must_retry = method == "GET"
                && num_retries < 5
                && match &result {
                    Ok((status, _)) => status.is_server_error() || status.as_u16() == 429,
                    Err(_) => true,
                };
            if must_retry {
                num_retries += 1;
                thread::sleep(self.config.poll_interval);
                continue;
            }

            let (status, body) = result.map_err(|err| format!("{method} {path}: {err}"))?;
            if status == ureq::http::StatusCode::NOT_FOUND
                || (method == "GET" && status == ureq::http::StatusCode::FORBIDDEN)
            {
                return Ok(None);
            }
            if !status.is_success() {
                return Err(format!("{method} {path}: HTTP status {status}: {body}"));
            }
            if body.is_empty() {
                return Ok(Some(serde_json::Value::Null));
            }
            return serde_json::from_str(&body)
                .map(Some)
                .map_err(|err| format!("{method} {path}: invalid response: {err}"));
        }
    }
}

/// Returns `true` if the object found in a response of the API has the given tag.
pub fn has_tag(object: &serde_json::Value, tag: &str) -> bool {
    object["tags"]
        .as_array()
        .is_some_and(|tags| tags.iter().any(|t| t == tag))
}

/// Returns `true` if `prefix` is a string containing a /64 prefix in the CIDR notation, and if this
/// prefix contains the given address.
pub fn is_prefix_of(prefix: &serde_json::Value, ip: Ipv6Addr) -> bool {
    prefix
        .as_str()
        .and_then(|prefix| prefix.strip_suffix("/64"))
        .and_then(|prefix| prefix.parse::<Ipv6Addr>().ok())
        .is_some_and(|prefix| prefix.segments()[..4] == ip.segments()[..4])
}
