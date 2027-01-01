// Copyright 2026  Pierre Krieger

//! Downloads resources with HTTP/1.1, over the `tcp` interface.
//!
//! The [`Network`] never waits for anything. It sends requests on the `tcp`, `timer`, and `udp`
//! interfaces, and [`Network::on_response`] must be called when one of them is answered.
//!
//! Connections are encrypted with TLS, except for `http://` URLs. The cryptography is entirely
//! written in Rust, so that building the program doesn't require a C compiler.

mod dns;
mod http;

pub use http::Response;

use crate::{machine_id_public, tcp, timer, udp};
use alloc::{
    collections::{BTreeMap, VecDeque},
    format,
    string::String,
    sync::Arc,
    vec::Vec,
};
use blitz_traits::net::{Method, Url, http::header};
use core::{fmt, net::Ipv4Addr, time::Duration};
use std::time::Instant;

/// Downloads resources. See the documentation of the module.
pub struct Network {
    /// Configuration of all the TLS connections.
    tls_config: Arc<rustls::ClientConfig>,
    /// DNS resolvers, which are queried in turn.
    // TODO: use the ones of the local network once an interface makes it possible to know them
    dns_resolvers: [Ipv4Addr; 2],
    /// Local port that the DNS queries are sent from. `None` if there hasn't been any query yet.
    udp_port: Option<u64>,
    /// Identifier of the next request to send on an interface.
    next_request_id: u32,
    /// Requests that haven't been answered yet.
    pending: BTreeMap<u32, PendingRequest>,
    /// Addresses of the domains that have been resolved, and when they have been.
    addresses: BTreeMap<String, (Ipv4Addr, Instant)>,
    /// Domains that are being resolved.
    lookups: BTreeMap<String, Lookup>,
    /// Identifier of the next element to insert in [`Network::fetches`].
    next_fetch_id: FetchId,
    /// Downloads in progress.
    fetches: BTreeMap<FetchId, Fetch>,
    /// Connections that are open, including the ones that aren't used by any download.
    connections: BTreeMap<u64, Connection>,
    /// See [`Network::next_finished`].
    finished: VecDeque<(FetchId, Result<Fetched, FetchError>)>,
}

/// Identifies a download.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FetchId(u64);

/// Resource to download.
#[derive(Debug, Clone)]
pub struct Request {
    pub url: Url,
    pub method: Method,
    /// Value of the `Accept` header.
    pub accept: String,
    /// Type of the body, if there is one.
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// Successful download. This includes the errors that the server reports with a status code.
#[derive(Debug)]
pub struct Fetched {
    /// URL of the resource. Different from the one of the request in case of redirection.
    pub url: Url,
    pub response: Response,
}

/// Reason why a download has failed.
#[derive(Debug)]
pub enum FetchError {
    /// The URL isn't an HTTP one, or doesn't have a valid host.
    UnsupportedUrl,
    /// The DNS resolvers don't know the domain, or don't answer.
    DomainNotFound,
    ConnectionRefused,
    Unreachable,
    ConnectionTimedOut,
    ConnectionFailed,
    /// The connection has failed after it has been opened.
    ConnectionLost,
    /// The connection isn't secure, for example because the certificate of the server is invalid.
    Tls(rustls::Error),
    InvalidResponse,
    TooManyRedirections,
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::UnsupportedUrl => write!(f, "This kind of address isn't supported."),
            FetchError::DomainNotFound => write!(f, "The server can't be found."),
            FetchError::ConnectionRefused => write!(f, "The server refuses the connection."),
            FetchError::Unreachable => write!(f, "The server can't be reached."),
            FetchError::ConnectionTimedOut => write!(f, "The server doesn't respond."),
            FetchError::ConnectionFailed => write!(f, "The connection to the server has failed."),
            FetchError::ConnectionLost => write!(f, "The connection has been interrupted."),
            FetchError::Tls(err) => write!(f, "The connection isn't secure: {err}."),
            FetchError::InvalidResponse => write!(f, "The server has sent an invalid response."),
            FetchError::TooManyRedirections => write!(f, "The server redirects endlessly."),
        }
    }
}

/// Request that hasn't been answered yet. See [`Network::pending`].
enum PendingRequest {
    /// Waiting for a UDP datagram.
    Datagram,
    /// Answered when the DNS query sent for this domain times out.
    LookupTimeout(String),
    /// Opening a connection for this download.
    Connect(FetchId),
    /// Waiting for some data on this connection.
    Receive(u64),
    /// Sending some data. The response doesn't matter, as errors are also reported when receiving.
    Send,
}

/// Domain that is being resolved.
struct Lookup {
    /// Identifier of the DNS queries. Unpredictable, in order to make it harder for an attacker to
    /// forge an answer.
    query_id: u16,
    /// Number of queries that have been sent so far.
    num_queries: usize,
    /// Identifier of the request of the `timer` interface that indicates that the latest query has
    /// timed out.
    timeout_request: u32,
}

/// Download in progress.
struct Fetch {
    request: Request,
    /// Server to connect to. Always corresponds to the URL of the request.
    origin: Origin,
    num_redirections: usize,
    state: FetchState,
}

/// See [`Fetch::state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchState {
    /// Waiting either for the domain to be resolved, or for other downloads from the same server to
    /// finish.
    Waiting,
    /// A connection is being opened.
    Connecting,
    /// The request has been sent on this connection.
    Connected(u64),
}

/// Server, alongside with how to connect to it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    /// `true` for HTTPS.
    secure: bool,
    host: url::Host,
    port: u16,
}

/// Connection to a server. There is always a [`PendingRequest::Receive`] for each connection.
struct Connection {
    origin: Origin,
    /// `None` if the connection isn't encrypted.
    tls: Option<rustls::ClientConnection>,
    /// Download that uses this connection, if any.
    fetch: Option<FetchId>,
    /// Decodes the response to the current download.
    decoder: http::Decoder,
    /// `true` if a previous download has already used this connection. The server might then close
    /// it at the same time as a request is sent.
    reused: bool,
}

impl Network {
    /// All the requests are sent with an identifier superior or equal to `first_request_id`.
    pub fn new(first_request_id: u32) -> Self {
        let Ok(tls_config) =
            rustls::ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
                .with_safe_default_protocol_versions()
        else {
            // The provider supports the default versions.
            unreachable!()
        };
        let mut tls_config = tls_config
            .with_root_certificates(rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
            .with_no_client_auth();
        tls_config.alpn_protocols = Vec::from([b"http/1.1".to_vec()]);

        Network {
            tls_config: Arc::new(tls_config),
            dns_resolvers: [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)],
            udp_port: None,
            next_request_id: first_request_id,
            pending: BTreeMap::new(),
            addresses: BTreeMap::new(),
            lookups: BTreeMap::new(),
            next_fetch_id: FetchId(0),
            fetches: BTreeMap::new(),
            connections: BTreeMap::new(),
            finished: VecDeque::new(),
        }
    }

    /// Starts downloading a resource. [`Network::next_finished`] will eventually return the
    /// outcome, unless [`Network::cancel`] is called.
    pub fn fetch(&mut self, request: Request) -> FetchId {
        let id = self.next_fetch_id;
        self.next_fetch_id.0 += 1;
        self.start_fetch(id, request, 0);
        self.start_waiting_fetches();
        id
    }

    /// Stops a download. Does nothing if it is already finished.
    pub fn cancel(&mut self, id: FetchId) {
        self.finished.retain(|(finished, _)| *finished != id);
        if let Some(Fetch {
            state: FetchState::Connected(connection),
            ..
        }) = self.fetches.remove(&id)
        {
            self.close_connection(connection);
            self.start_waiting_fetches();
        }
    }

    /// Returns the outcome of a download that is finished, from the oldest to the most recent. Each
    /// outcome is only returned once.
    #[inline]
    pub fn next_finished(&mut self) -> Option<(FetchId, Result<Fetched, FetchError>)> {
        self.finished.pop_front()
    }

    /// Must be called when the program receives the response to a request that it hasn't sent by
    /// itself.
    ///
    /// # Panic
    ///
    /// Panics if the request hasn't been sent by the [`Network`], or if the response is invalid.
    pub fn on_response(&mut self, request_id: u32, response: &[u8]) {
        let Some(request) = self.pending.remove(&request_id) else {
            panic!("response to an unknown request")
        };
        match request {
            PendingRequest::Send => {}
            PendingRequest::Datagram => {
                self.receive_datagram();
                match udp::NextIncomingOnPortResponse::decode(response) {
                    // The datagrams that aren't answers to a DNS query are ignored.
                    Ok(udp::NextIncomingOnPortResponse::UdpIpv4Message(message)) => {
                        if message.remote_port == 53
                            && self
                                .dns_resolvers
                                .contains(&Ipv4Addr::from(message.remote_address))
                            && let Some(answer) = dns::decode_answer(message.payload)
                            && let Some(domain) = self
                                .lookups
                                .iter()
                                .find(|(_, lookup)| lookup.query_id == answer.query_id)
                                .map(|(domain, _)| domain.clone())
                        {
                            if let Some(address) = answer.address {
                                self.lookups.remove(&domain);
                                self.addresses.insert(domain, (address, Instant::now()));
                            } else {
                                self.on_domain_not_found(&domain);
                            }
                        }
                    }
                    // The resolvers only have IPv4 addresses.
                    Ok(udp::NextIncomingOnPortResponse::UdpIpv6Message(_)) => {}
                    // The port is never unbound.
                    response => panic!("unexpected UDP response: {response:?}"),
                }
            }
            PendingRequest::LookupTimeout(domain) => {
                if self
                    .lookups
                    .get(&domain)
                    .is_some_and(|lookup| lookup.timeout_request == request_id)
                {
                    self.send_dns_query(domain);
                }
            }
            PendingRequest::Connect(fetch) => {
                let error = match tcp::ConnectResponse::decode(response) {
                    Ok(tcp::ConnectResponse::Connected(connected)) => {
                        self.on_connected(fetch, connected.connection.0);
                        None
                    }
                    Ok(tcp::ConnectResponse::ConnectFailure(failure)) => {
                        Some(match failure.reason {
                            tcp::ConnectFailureReason::ConnectionRefused(_) => {
                                FetchError::ConnectionRefused
                            }
                            tcp::ConnectFailureReason::Unreachable(_) => FetchError::Unreachable,
                            tcp::ConnectFailureReason::TimedOut(_) => {
                                FetchError::ConnectionTimedOut
                            }
                            tcp::ConnectFailureReason::OtherFailure(_) => {
                                FetchError::ConnectionFailed
                            }
                        })
                    }
                    Err(err) => panic!("invalid TCP response: {err:?}"),
                };
                if let Some(error) = error {
                    self.finish(fetch, Err(error));
                }
            }
            // The connection might have been closed since then.
            PendingRequest::Receive(connection) if !self.connections.contains_key(&connection) => {}
            PendingRequest::Receive(connection) => {
                match tcp::ReceiveResponse::decode(response) {
                    Ok(tcp::ReceiveResponse::Received(received)) => {
                        self.on_data(connection, received.data);
                    }
                    Ok(tcp::ReceiveResponse::EndOfData(_)) => self.on_end(connection, true),
                    Ok(tcp::ReceiveResponse::ConnectionLost(_)) => self.on_end(connection, false),
                    Err(err) => panic!("invalid TCP response: {err:?}"),
                }
                if self.connections.contains_key(&connection) {
                    self.receive(connection);
                }
            }
        }
        self.start_waiting_fetches();
    }

    /// Adds an element to [`Network::fetches`], or finishes the download immediately if the URL
    /// isn't supported.
    fn start_fetch(&mut self, id: FetchId, request: Request, num_redirections: usize) {
        let secure = match request.url.scheme() {
            "https" => Some(true),
            "http" => Some(false),
            _ => None,
        };
        let (Some(secure), Some(host), Some(port)) = (
            secure,
            request.url.host(),
            request.url.port_or_known_default(),
        ) else {
            self.finished
                .push_back((id, Err(FetchError::UnsupportedUrl)));
            return;
        };
        let origin = Origin {
            secure,
            host: host.to_owned(),
            port,
        };
        self.fetches.insert(
            id,
            Fetch {
                request,
                origin,
                num_redirections,
                state: FetchState::Waiting,
            },
        );
    }

    /// Makes progress on all the downloads in the [`FetchState::Waiting`] state. Must be called
    /// after anything that they might be waiting for.
    fn start_waiting_fetches(&mut self) {
        let waiting = self
            .fetches
            .iter()
            .filter(|(_, fetch)| fetch.state == FetchState::Waiting)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();

        for id in waiting {
            // A download might have failed because of a previous iteration.
            let Some(fetch) = self.fetches.get(&id) else {
                continue;
            };
            let origin = fetch.origin.clone();

            if let Some((connection, _)) = self
                .connections
                .iter()
                .find(|(_, connection)| connection.fetch.is_none() && connection.origin == origin)
            {
                self.send_http_request(id, *connection);
                continue;
            }

            // Same limit as the other browsers.
            let num_connections = self
                .fetches
                .values()
                .filter(|fetch| fetch.origin == origin && fetch.state != FetchState::Waiting)
                .count();
            if num_connections >= 6 {
                continue;
            }

            let remote_address = match origin.host {
                url::Host::Ipv4(address) => tcp::ConnectRequestRemoteAddress::Ipv4Address(
                    tcp::Ipv4Address(address.octets()),
                ),
                url::Host::Ipv6(address) => tcp::ConnectRequestRemoteAddress::Ipv6Address(
                    tcp::Ipv6Address(address.octets()),
                ),
                url::Host::Domain(domain) => {
                    // TODO: use the validity period indicated by the DNS resolver
                    let address = self
                        .addresses
                        .get(&domain)
                        .filter(|(_, resolved)| resolved.elapsed() < Duration::from_secs(300))
                        .map(|(address, _)| *address);
                    if let Some(address) = address {
                        tcp::ConnectRequestRemoteAddress::Ipv4Address(tcp::Ipv4Address(
                            address.octets(),
                        ))
                    } else {
                        if !self.lookups.contains_key(&domain) {
                            let mut query_id = [0; 2];
                            if self
                                .tls_config
                                .crypto_provider()
                                .secure_random
                                .fill(&mut query_id)
                                .is_err()
                            {
                                // The handler of the `random` interface never fails.
                                unreachable!()
                            }
                            self.lookups.insert(
                                domain.clone(),
                                Lookup {
                                    query_id: u16::from_be_bytes(query_id),
                                    num_queries: 0,
                                    timeout_request: 0,
                                },
                            );
                            self.send_dns_query(domain);
                        }
                        continue;
                    }
                }
            };

            let request_id = self.insert_pending(PendingRequest::Connect(id));
            tcp::emit_connect_request_with_id(
                request_id,
                &tcp::ConnectRequest {
                    tag: (),
                    remote_address,
                    remote_port: u64::from(origin.port),
                },
            );
            if let Some(fetch) = self.fetches.get_mut(&id) {
                fetch.state = FetchState::Connecting;
            }
        }
    }

    /// Sends a DNS query to the next resolver. If there have been too many queries, all the
    /// downloads that wait for this domain fail.
    ///
    /// The domain must be in [`Network::lookups`].
    fn send_dns_query(&mut self, domain: String) {
        let Some(lookup) = self.lookups.get(&domain) else {
            // See the documentation of the function.
            unreachable!()
        };
        let query_id = lookup.query_id;
        let num_queries = lookup.num_queries;
        let query = dns::encode_query(query_id, &domain).filter(|_| num_queries < 6);
        let Some(query) = query else {
            self.on_domain_not_found(&domain);
            return;
        };

        let local_port = match self.udp_port {
            Some(port) => port,
            None => {
                // Both requests are answered immediately.
                let request_id = self.insert_pending(PendingRequest::Send);
                self.pending.remove(&request_id);
                machine_id_public::emit_public_key_request_with_id(
                    request_id,
                    &machine_id_public::PublicKeyRequest { tag: () },
                );
                let Ok(Ok(machine_id_public::PublicKeyResponse {
                    tag: (),
                    public_key: machine_public_key,
                })) = kernel_bindings::next_response(request_id)
                    .as_deref()
                    .map(machine_id_public::PublicKeyResponse::decode)
                else {
                    panic!("no valid response from the handler of `machine-id-public`")
                };
                udp::emit_bind_any_request_with_id(
                    request_id,
                    &udp::BindAnyRequest {
                        tag: (),
                        machine_public_key,
                    },
                );
                let Ok(response) = kernel_bindings::next_response(request_id) else {
                    panic!("the handler of the `udp` interface has terminated")
                };
                let Ok(udp::BindAnyResponse::BoundAny(bound)) =
                    udp::BindAnyResponse::decode(&response)
                else {
                    self.on_domain_not_found(&domain);
                    return;
                };
                self.udp_port = Some(bound.local_port);
                self.receive_datagram();
                bound.local_port
            }
        };
        udp::emit_udp_ipv4_message(&udp::UdpIpv4Message {
            tag: (),
            local_port,
            remote_address: self.dns_resolvers[num_queries % self.dns_resolvers.len()].octets(),
            remote_port: 53,
            payload: &query,
        });

        let timeout_request = self.insert_pending(PendingRequest::LookupTimeout(domain.clone()));
        timer::emit_wake_up_in_request_with_id(
            timeout_request,
            &timer::WakeUpInRequest {
                tag: (),
                nanoseconds: 2_000_000_000,
            },
        );
        self.lookups.insert(
            domain,
            Lookup {
                query_id,
                num_queries: num_queries + 1,
                timeout_request,
            },
        );
    }

    /// Removes the domain from [`Network::lookups`], and finishes the downloads that wait for it.
    fn on_domain_not_found(&mut self, domain: &str) {
        self.lookups.remove(domain);
        let failed = self
            .fetches
            .iter()
            .filter(|(_, fetch)| {
                fetch.state == FetchState::Waiting
                    && matches!(&fetch.origin.host, url::Host::Domain(host) if host == domain)
            })
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in failed {
            self.finish(id, Err(FetchError::DomainNotFound));
        }
    }

    /// Must be called when a connection has been opened for the given download.
    fn on_connected(&mut self, fetch_id: FetchId, connection: u64) {
        let Some(fetch) = self.fetches.get(&fetch_id) else {
            // The download has been cancelled.
            tcp::emit_close_notification(&tcp::CloseNotification {
                tag: (),
                connection: tcp::Connection(connection),
            });
            return;
        };
        let origin = fetch.origin.clone();

        let tls = if origin.secure {
            let server_name = match &origin.host {
                url::Host::Domain(domain) => {
                    rustls::pki_types::ServerName::try_from(domain.clone()).ok()
                }
                url::Host::Ipv4(address) => Some(rustls::pki_types::ServerName::from(
                    core::net::IpAddr::V4(*address),
                )),
                url::Host::Ipv6(address) => Some(rustls::pki_types::ServerName::from(
                    core::net::IpAddr::V6(*address),
                )),
            };
            let tls = server_name.and_then(|server_name| {
                rustls::ClientConnection::new(self.tls_config.clone(), server_name).ok()
            });
            let Some(mut tls) = tls else {
                tcp::emit_close_notification(&tcp::CloseNotification {
                    tag: (),
                    connection: tcp::Connection(connection),
                });
                self.finish(fetch_id, Err(FetchError::UnsupportedUrl));
                return;
            };
            // The HTTP request is written before the handshake is finished, and must be kept in
            // memory in the meanwhile.
            tls.set_buffer_limit(None);
            Some(tls)
        } else {
            None
        };

        self.connections.insert(
            connection,
            Connection {
                origin,
                tls,
                fetch: None,
                decoder: http::Decoder::new(),
                reused: false,
            },
        );
        self.receive(connection);
        self.send_http_request(fetch_id, connection);
    }

    /// Assigns an unused connection to a download, and sends the HTTP request.
    ///
    /// Both must exist.
    fn send_http_request(&mut self, fetch_id: FetchId, connection_id: u64) {
        let (Some(fetch), Some(connection)) = (
            self.fetches.get_mut(&fetch_id),
            self.connections.get_mut(&connection_id),
        ) else {
            // See the documentation of the function.
            unreachable!()
        };
        fetch.state = FetchState::Connected(connection_id);
        connection.fetch = Some(fetch_id);
        connection.decoder = http::Decoder::new();

        let request = &fetch.request;
        let mut head = format!("{} {}", request.method, request.url.path());
        if let Some(query) = request.url.query() {
            head.push('?');
            head.push_str(query);
        }
        head.push_str(&format!(" HTTP/1.1\r\nHost: {}", fetch.origin.host));
        // The port is `None` if it is the default one of the scheme.
        if let Some(port) = request.url.port() {
            head.push_str(&format!(":{port}"));
        }
        head.push_str(&format!(
            "\r\nUser-Agent: Mozilla/5.0 (Redshirt) Blitz/0.3\r\nAccept: {}\r\n\
            Accept-Language: en\r\nAccept-Encoding: identity\r\n",
            request.accept
        ));
        if let Some(content_type) = &request.content_type {
            head.push_str(&format!("Content-Type: {content_type}\r\n"));
        }
        if !request.body.is_empty() || request.method == Method::POST {
            head.push_str(&format!("Content-Length: {}\r\n", request.body.len()));
        }
        head.push_str("\r\n");
        let mut data = head.into_bytes();
        data.extend_from_slice(&request.body);

        if let Some(tls) = &mut connection.tls {
            // Writing to memory never fails, and there is no limit to the size of the buffer.
            std::io::Write::write_all(&mut tls.writer(), &data).unwrap_or_else(|_| unreachable!());
            self.flush_tls(connection_id);
        } else {
            self.send(connection_id, &data);
        }
    }

    /// Must be called when some data has been received on a connection that exists.
    fn on_data(&mut self, connection_id: u64, received: &[u8]) {
        let Some(connection) = self.connections.get_mut(&connection_id) else {
            // See the documentation of the function.
            unreachable!()
        };

        let mut tls_error = None;
        let mut closed = false;
        let mut decrypted = Vec::new();
        let mut data = received;
        if let Some(tls) = &mut connection.tls {
            while !data.is_empty() && !closed && tls_error.is_none() {
                // Reading from memory never fails, and `process_new_packets` guarantees that there
                // is some space left in the buffer.
                if !matches!(tls.read_tls(&mut data), Ok(1..)) {
                    unreachable!()
                }
                match tls.process_new_packets() {
                    Ok(state) => {
                        let start = decrypted.len();
                        decrypted.resize(start + state.plaintext_bytes_to_read(), 0);
                        // This number of bytes is available.
                        std::io::Read::read_exact(&mut tls.reader(), &mut decrypted[start..])
                            .unwrap_or_else(|_| unreachable!());
                        closed = state.peer_has_closed();
                    }
                    Err(err) => tls_error = Some(err),
                }
            }
            data = &decrypted;
            // There might be a response to what has been received, for example a part of the
            // handshake or an alert.
            self.flush_tls(connection_id);
        }

        if let Some(error) = tls_error {
            self.fail_connection(connection_id, FetchError::Tls(error));
            return;
        }

        if !data.is_empty() {
            let Some(connection) = self.connections.get_mut(&connection_id) else {
                // Not removed by the code above.
                unreachable!()
            };
            if connection.fetch.is_none() || connection.decoder.on_data(data).is_err() {
                self.fail_connection(connection_id, FetchError::InvalidResponse);
                return;
            }
            if connection.decoder.is_finished() {
                self.on_http_response(connection_id);
            }
        }

        if closed && self.connections.contains_key(&connection_id) {
            self.on_end(connection_id, true);
        }
    }

    /// Must be called when nothing more will be received on a connection that exists. `clean` is
    /// `false` if this is due to an error.
    fn on_end(&mut self, connection_id: u64, clean: bool) {
        let Some(connection) = self.connections.get_mut(&connection_id) else {
            // See the documentation of the function.
            unreachable!()
        };
        if clean && connection.fetch.is_some() && connection.decoder.on_end().is_ok() {
            self.on_http_response(connection_id);
        } else {
            self.fail_connection(connection_id, FetchError::ConnectionLost);
        }
    }

    /// Must be called when the response to the download that uses the given connection is complete.
    /// Closes the connection if it can't be used again.
    fn on_http_response(&mut self, connection_id: u64) {
        let Some(connection) = self.connections.get_mut(&connection_id) else {
            // See the documentation of the function.
            unreachable!()
        };
        let Some(fetch_id) = connection.fetch.take() else {
            // Connections without a download never have a complete response.
            unreachable!()
        };
        let decoder = core::mem::replace(&mut connection.decoder, http::Decoder::new());
        connection.reused = true;
        if !decoder.can_reuse_connection() {
            self.close_connection(connection_id);
        }
        let response = decoder.into_response();

        let Some(fetch) = self.fetches.get(&fetch_id) else {
            // The connection is closed when a download is cancelled.
            unreachable!()
        };
        let redirection = Some(&response)
            .filter(|response| matches!(response.status, 301 | 302 | 303 | 307 | 308))
            .and_then(|response| response.header(header::LOCATION.as_str()))
            .and_then(|location| fetch.request.url.join(location).ok());
        let Some(mut url) = redirection else {
            let url = fetch.request.url.clone();
            self.finish(fetch_id, Ok(Fetched { url, response }));
            return;
        };
        if fetch.num_redirections >= 20 {
            self.finish(fetch_id, Err(FetchError::TooManyRedirections));
            return;
        }
        if url.fragment().is_none() {
            url.set_fragment(fetch.request.url.fragment());
        }
        let num_redirections = fetch.num_redirections + 1;
        let Some(Fetch { mut request, .. }) = self.fetches.remove(&fetch_id) else {
            // Checked above.
            unreachable!()
        };
        request.url = url;
        if response.status == 303
            || (matches!(response.status, 301 | 302) && request.method == Method::POST)
        {
            request.method = Method::GET;
            request.content_type = None;
            request.body.clear();
        }
        self.start_fetch(fetch_id, request, num_redirections);
    }

    /// Closes a connection that has failed, and finishes the download that uses it, if any. The
    /// connection must exist.
    fn fail_connection(&mut self, connection_id: u64, error: FetchError) {
        let Some(connection) = self.connections.get(&connection_id) else {
            // See the documentation of the function.
            unreachable!()
        };
        // Servers close the connections that haven't been used for a while. If this happens at the
        // same time as a request is sent, the request must be sent again on another connection.
        let retry = connection.reused && connection.decoder.is_empty();
        let fetch_id = connection.fetch;
        self.close_connection(connection_id);

        let Some(fetch_id) = fetch_id else {
            return;
        };
        if retry
            && let Some(fetch) = self.fetches.get_mut(&fetch_id)
            && fetch.request.method == Method::GET
        {
            fetch.state = FetchState::Waiting;
            return;
        }
        self.finish(fetch_id, Err(error));
    }

    /// Removes a download from the list, and reports its outcome. Does nothing if it doesn't exist.
    fn finish(&mut self, id: FetchId, outcome: Result<Fetched, FetchError>) {
        if self.fetches.remove(&id).is_some() {
            self.finished.push_back((id, outcome));
        }
    }

    /// Closes a connection and removes it from the list.
    fn close_connection(&mut self, connection: u64) {
        self.connections.remove(&connection);
        tcp::emit_close_notification(&tcp::CloseNotification {
            tag: (),
            connection: tcp::Connection(connection),
        });
    }

    /// Sends everything that a TLS connection wants to send. The connection must exist and be
    /// encrypted.
    fn flush_tls(&mut self, connection_id: u64) {
        let Some(tls) = self
            .connections
            .get_mut(&connection_id)
            .and_then(|connection| connection.tls.as_mut())
        else {
            // See the documentation of the function.
            unreachable!()
        };
        let mut data = Vec::new();
        while tls.wants_write() {
            // Writing to memory never fails.
            tls.write_tls(&mut data).unwrap_or_else(|_| unreachable!());
        }
        if !data.is_empty() {
            self.send(connection_id, &data);
        }
    }

    /// Sends some data on a connection.
    fn send(&mut self, connection: u64, data: &[u8]) {
        let request_id = self.insert_pending(PendingRequest::Send);
        tcp::emit_send_request_with_id(
            request_id,
            &tcp::SendRequest {
                tag: (),
                connection: tcp::Connection(connection),
                data,
            },
        );
    }

    /// Starts waiting for data on a connection.
    fn receive(&mut self, connection: u64) {
        let request_id = self.insert_pending(PendingRequest::Receive(connection));
        tcp::emit_receive_request_with_id(
            request_id,
            &tcp::ReceiveRequest {
                tag: (),
                connection: tcp::Connection(connection),
            },
        );
    }

    /// Starts waiting for a UDP datagram. [`Network::udp_port`] must be `Some`.
    fn receive_datagram(&mut self) {
        let Some(local_port) = self.udp_port else {
            // See the documentation of the function.
            unreachable!()
        };
        let request_id = self.insert_pending(PendingRequest::Datagram);
        udp::emit_next_incoming_on_port_request_with_id(
            request_id,
            &udp::NextIncomingOnPortRequest {
                tag: (),
                local_port,
            },
        );
    }

    /// Adds a request to [`Network::pending`], and returns the identifier that it must be sent
    /// with.
    fn insert_pending(&mut self, request: PendingRequest) -> u32 {
        let id = self.next_request_id;
        // TODO: handle the identifiers wrapping around, after four billion requests
        self.next_request_id += 1;
        self.pending.insert(id, request);
        id
    }
}
