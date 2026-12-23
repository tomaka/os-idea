// Copyright 2026  Pierre Krieger

//! Sends an HTTP/3 request for `https://example.com/`, and prints the body of the response
//! through the `test` interface. Prints `Starting HTTP3 demo` first, as soon as it starts.
//!
//! The program first resolves the name of the server by sending DNS queries to public DNS
//! resolvers. It then connects to the server with QUIC, which is implemented by `quinn-proto` on
//! top of the `udp` interface, and sends a single `GET` request. The cryptography of TLS and of
//! QUIC is entirely written in Rust, so that building the program doesn't require a C compiler.
//! See the `quic_crypto` module. Only the subset of HTTP/3 and
//! of QPACK that this requires is implemented: the dynamic table of QPACK is left disabled, the
//! headers of the response are ignored except for the status code, and so is everything that
//! the server sends on other streams than the one of the request.
//!
//! The program waits for UDP datagrams and for timers at the same time. It thus sends its
//! requests with the `emit_*_with_id` functions and receives their responses with
//! `interface.wait_for_message`, rather than waiting for the response to each request in turn.
//! The WASI functions that the standard library and the dependencies call, for example in order
//! to read the clock or to generate random numbers, receive messages as well, and pass the ones
//! that aren't for them to [`redshirt_wasi_foreign_message`].

extern crate alloc;

use alloc::{collections::VecDeque, format, string::String, sync::Arc, vec, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::{sync::Mutex, time::Instant};

mod quic_crypto;

interface_bindings::interface_bindings!("../../interfaces/random.cddl");
interface_bindings::interface_bindings!("../../interfaces/test.cddl");
interface_bindings::interface_bindings!("../../interfaces/timer.cddl");
interface_bindings::interface_bindings!("../../interfaces/udp.cddl");

/// Messages that the WASI functions have received while waiting for the response to one of
/// their own requests, from the oldest to the newest. See [`redshirt_wasi_foreign_message`].
static FOREIGN_MESSAGES: Mutex<VecDeque<Vec<u8>>> = Mutex::new(VecDeque::new());

#[link(wasm_import_module = "interface")]
unsafe extern "C" {
    /// Waits for a message, writes it to the `len` bytes starting at `ptr`, and returns its
    /// length. If the message is larger than `len`, nothing is written, and the same message is
    /// returned by the next call. See the documentation of the executor for the format of
    /// messages.
    fn wait_for_message(ptr: *mut u8, len: usize) -> usize;
}

/// Called by the WASI functions, as implemented by `wasi-to-redshirt`, for each message that
/// they receive and that isn't the response they are waiting for. The message is the `len`
/// bytes starting at `ptr`, and is later returned by [`next_response`].
///
/// # Safety
///
/// `ptr` must point to `len` bytes that are valid for reads.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn redshirt_wasi_foreign_message(ptr: *const u8, len: usize) {
    // SAFETY: guaranteed by the caller.
    let message = unsafe { core::slice::from_raw_parts(ptr, len) };
    let Ok(mut foreign_messages) = FOREIGN_MESSAGES.lock() else {
        // The program has a single thread, which never panics while holding the lock.
        unreachable!()
    };
    foreign_messages.push_back(message.to_vec());
}

fn main() {
    // Identifier of the latest request sent by this program. Each request has its own
    // identifier. The identifier 0 is never used, as it is the one that the WASI functions use.
    let mut request_id = 0u32;

    // The response is waited for, as the code below would otherwise mistake it for the response
    // to its own requests.
    request_id += 1;
    test::emit_hello_request_with_id(request_id, &test::HelloRequest("Starting HTTP3 demo"));
    next_response();

    request_id += 1;
    udp::emit_bind_any_request_with_id(request_id, &udp::BindAnyRequest { tag: () });
    let local_port = match udp::BindAnyResponse::decode(&next_response().1) {
        Ok(udp::BindAnyResponse::BoundAny(udp::BoundAny {
            tag: (),
            local_port,
        })) => local_port,
        _ => {
            test::emit_hello_request_with_id(
                u32::MAX,
                &test::HelloRequest("http3-test: no UDP port available"),
            );
            return;
        }
    };

    // The identifier of the DNS queries must be unpredictable, in order to make it harder for
    // an attacker to forge an answer.
    request_id += 1;
    random::emit_generate_request_with_id(
        request_id,
        &random::GenerateRequest { tag: (), length: 2 },
    );
    let dns_query_id = match random::GenerateResponse::decode(&next_response().1) {
        Ok(random::GenerateResponse {
            tag: (),
            data: &[first, second],
        }) => [first, second],
        // The handler of the interface always returns the requested number of bytes.
        _ => unreachable!(),
    };

    let server_name = "example.com";

    // Recursive query for the `A` records of the server.
    let mut dns_query = Vec::from(dns_query_id);
    dns_query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in server_name.split('.') {
        // The labels of `server_name` are all shorter than 64 bytes.
        dns_query.push(u8::try_from(label.len()).unwrap_or_else(|_| unreachable!()));
        dns_query.extend_from_slice(label.as_bytes());
    }
    dns_query.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);

    // TODO: use the DNS resolvers of the local network once an interface makes it possible to
    // know them
    let dns_resolvers = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
    let mut num_dns_queries_sent = 0usize;
    // Identifier of the `wake-up-in` request answered when the latest DNS query times out.
    // `None` if a new DNS query must be sent.
    let mut dns_timeout_request = None::<u32>;
    // Identifier of the `next-incoming-on-port` request that hasn't been answered yet, if any.
    let mut receive_request = None::<u32>;

    // The DNS resolvers are queried in turn until one of them answers with an address.
    let server_address = loop {
        if dns_timeout_request.is_none() {
            if num_dns_queries_sent == 3 * dns_resolvers.len() {
                test::emit_hello_request_with_id(
                    u32::MAX,
                    &test::HelloRequest(&format!("http3-test: failed to resolve {server_name}")),
                );
                return;
            }
            send_datagram(
                local_port,
                SocketAddr::new(
                    IpAddr::V4(dns_resolvers[num_dns_queries_sent % dns_resolvers.len()]),
                    53,
                ),
                &dns_query,
            );
            num_dns_queries_sent += 1;
            request_id += 1;
            dns_timeout_request = Some(request_id);
            timer::emit_wake_up_in_request_with_id(
                request_id,
                &timer::WakeUpInRequest {
                    tag: (),
                    nanoseconds: 2_000_000_000,
                },
            );
        }
        if receive_request.is_none() {
            request_id += 1;
            receive_request = Some(request_id);
            udp::emit_next_incoming_on_port_request_with_id(
                request_id,
                &udp::NextIncomingOnPortRequest {
                    tag: (),
                    local_port,
                },
            );
        }

        let (id, response) = next_response();
        if dns_timeout_request == Some(id) {
            dns_timeout_request = None;
            continue;
        }
        if receive_request != Some(id) {
            continue;
        }
        receive_request = None;

        let Ok(udp::NextIncomingOnPortResponse::UdpIpv4Message(udp::UdpIpv4Message {
            remote_address,
            remote_port: 53,
            payload: answer,
            ..
        })) = udp::NextIncomingOnPortResponse::decode(&response)
        else {
            continue;
        };
        // The answer starts with a header of 12 bytes: the identifier of the query, flags, and
        // the number of items of each of the four sections that follow. Datagrams that aren't
        // the answer of a resolver to the query are ignored.
        let Some(header) = answer.first_chunk::<12>() else {
            continue;
        };
        if !dns_resolvers.contains(&Ipv4Addr::from(remote_address))
            || header[..2] != dns_query_id
            || header[2] & 0xf8 != 0x80
        {
            continue;
        }

        // Offset of the next item to decode in the answer, or `None` if the answer is invalid
        // or if the resolver reports an error. The header is followed with the questions,
        // which consist in a name, a type, and a class.
        let mut offset = (header[3] & 0x0f == 0).then_some(12usize);
        for _ in 0..u16::from_be_bytes([header[4], header[5]]) {
            offset = offset
                .and_then(|offset| skip_dns_name(answer, offset))
                .map(|offset| offset + 4);
        }
        // The questions are followed with the records, which consist in a name, a type, a
        // class, a time to live, and data preceded with its length. The address is the data of
        // a record of type `A` and of class `IN`.
        let mut address = None;
        for _ in 0..u16::from_be_bytes([header[6], header[7]]) {
            let Some(after_name) = offset.and_then(|offset| skip_dns_name(answer, offset)) else {
                break;
            };
            let Some(&[type0, type1, class0, class1, _, _, _, _, length0, length1]) = answer
                .get(after_name..)
                .and_then(|record| record.first_chunk::<10>())
            else {
                break;
            };
            let data_len = usize::from(u16::from_be_bytes([length0, length1]));
            let Some(data) = answer
                .get(after_name + 10..)
                .and_then(|data| data.get(..data_len))
            else {
                break;
            };
            if [type0, type1, class0, class1] == [0, 1, 0, 1]
                && let Ok(octets) = <[u8; 4]>::try_from(data)
            {
                address = Some(Ipv4Addr::from(octets));
                break;
            }
            offset = Some(after_name + 10 + data_len);
        }

        match address {
            Some(address) => break address,
            // There is no point in waiting for the timeout of a query that has been answered.
            None => dns_timeout_request = None,
        }
    };

    // TLS 1.3 is the only version of TLS that QUIC supports.
    // The cryptography is the one of RustCrypto, which is written in Rust only. The providers
    // that `rustls` and `quinn-proto` support by themselves contain C code, which requires a C
    // compiler that targets Wasm. See the `quic_crypto` module.
    let crypto_provider = rustls::crypto::CryptoProvider {
        cipher_suites: vec![rustls::SupportedCipherSuite::Tls13(
            &quic_crypto::TLS13_AES_128_GCM_SHA256,
        )],
        ..rustls_rustcrypto::provider()
    };
    // Key that authenticates the stateless resets that the server can send in order to close
    // the connection.
    let mut reset_key = [0u8; 64];
    if crypto_provider.secure_random.fill(&mut reset_key).is_err() {
        // The handler of the `random` interface never fails.
        unreachable!()
    }
    let Ok(tls_config) = rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
    else {
        // The provider supports TLS 1.3.
        unreachable!()
    };
    let mut tls_config = tls_config
        .with_root_certificates(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![b"h3".to_vec()];

    // The discovery of the MTU of the path is disabled, as it requires datagrams to never be
    // fragmented, which the `udp` interface doesn't guarantee.
    let mut endpoint = quinn_proto::Endpoint::new(
        Arc::new(quinn_proto::EndpointConfig::new(Arc::new(
            quic_crypto::HmacSha256Key::new(&reset_key),
        ))),
        None,
        false,
        None,
    );
    let mut now = Instant::now();
    let (connection_handle, mut connection) = match endpoint.connect(
        now,
        quinn_proto::ClientConfig::new(Arc::new(quic_crypto::ClientConfig(Arc::new(tls_config)))),
        SocketAddr::new(IpAddr::V4(server_address), 443),
        server_name,
    ) {
        Ok(connection) => connection,
        Err(err) => {
            test::emit_hello_request_with_id(
                u32::MAX,
                &test::HelloRequest(&format!("http3-test: failed to connect: {err}")),
            );
            return;
        }
    };

    // What is sent on the stream of the request: a `HEADERS` frame (type 1), whose length is
    // encoded as a variable-length integer of two bytes, and that contains the headers encoded
    // with QPACK. As the dynamic table isn't used, the headers start with two zeroes, and are
    // followed with one field line per header:
    //
    // - `:method: GET`, `:scheme: https`, and `:path: /`, which are the entries 17, 23, and 1
    //   of the static table, are encoded as a single byte whose two highest bits are set.
    // - `:authority` and `user-agent` are the names of the entries 0 and 95 of the static
    //   table. They are encoded as the index of the entry, on 4 bits prefixed with `0101` then
    //   one more byte if the index is 15 or more, followed with the length of the value and the
    //   value.
    let mut request_headers = vec![0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50];
    // The length of a value must be less than 127 in order to be encoded as a single byte.
    request_headers.push(
        u8::try_from(server_name.len())
            .ok()
            .filter(|len| *len < 127)
            .unwrap_or_else(|| unreachable!()),
    );
    request_headers.extend_from_slice(server_name.as_bytes());
    request_headers.extend_from_slice(b"\x5f\x50\x0ahttp3-test");
    let mut request = vec![0x01];
    request.extend_from_slice(
        &(0x4000
            | u16::try_from(request_headers.len())
                .ok()
                .filter(|len| *len < 0x4000)
                .unwrap_or_else(|| unreachable!()))
        .to_be_bytes(),
    );
    request.extend_from_slice(&request_headers);

    // Stream that the request has been sent on, once the connection is established.
    let mut request_stream = None;
    // Everything that has been received on `request_stream`.
    let mut response = Vec::new();
    // Identifier of the latest `wake-up-in` request, and moment when it is answered, if it
    // hasn't been answered yet.
    let mut timeout_request = None::<(u32, Instant)>;
    let mut transmit_buffer = Vec::new();

    // Each iteration reacts to what has happened since the previous one, then waits for a
    // datagram or for the next timeout of the connection.
    let outcome = loop {
        if connection
            .poll_timeout()
            .is_some_and(|timeout| timeout <= now)
        {
            connection.handle_timeout(now);
        }

        let mut error = None::<String>;
        let mut response_complete = false;

        while let Some(event) = connection.poll() {
            match event {
                quinn_proto::Event::Connected => {
                    // Each side of an HTTP/3 connection must open a control stream, which is a
                    // unidirectional stream that starts with the type of stream (0), and send
                    // its settings on it, here a `SETTINGS` frame (type 4) of length 0.
                    let control_stream = connection.streams().open(quinn_proto::Dir::Uni);
                    let stream = connection.streams().open(quinn_proto::Dir::Bi);
                    let (Some(control_stream), Some(stream)) = (control_stream, stream) else {
                        error = Some(String::from("the server doesn't allow opening streams"));
                        continue;
                    };
                    let control_written = connection
                        .send_stream(control_stream)
                        .write(&[0x00, 0x04, 0x00]);
                    let request_written = connection.send_stream(stream).write(&request);
                    let finished = connection.send_stream(stream).finish();
                    if !matches!(control_written, Ok(3))
                        || !matches!(request_written, Ok(written) if written == request.len())
                        || finished.is_err()
                    {
                        error = Some(String::from("failed to send the request"));
                    }
                    request_stream = Some(stream);
                }
                quinn_proto::Event::ConnectionLost { reason } => {
                    error = Some(format!("connection lost: {reason}"));
                }
                _ => {}
            }
        }

        if let Some(request_stream) = request_stream
            && let Ok(mut chunks) = connection.recv_stream(request_stream).read(true)
        {
            loop {
                match chunks.next(usize::MAX) {
                    Ok(Some(chunk)) => response.extend_from_slice(&chunk.bytes),
                    Ok(None) => {
                        response_complete = true;
                        break;
                    }
                    Err(quinn_proto::ReadError::Blocked) => break,
                    Err(quinn_proto::ReadError::Reset(code)) => {
                        error = Some(format!("the server has reset the stream with code {code}"));
                        break;
                    }
                }
            }
            let _ = chunks.finalize();
        }
        // Protects against a server that never stops sending.
        if response.len() > 16 * 1024 * 1024 {
            error = Some(String::from("the response is too large"));
        }

        // `0x100` is the HTTP/3 error code that indicates the absence of error.
        if error.is_some() || response_complete {
            connection.close(
                now,
                quinn_proto::VarInt::from_u32(0x100),
                bytes::Bytes::new(),
            );
        }

        while let Some(event) = connection.poll_endpoint_events() {
            if let Some(event) = endpoint.handle_event(connection_handle, event) {
                connection.handle_event(event);
            }
        }

        loop {
            transmit_buffer.clear();
            let Some(transmit) = connection.poll_transmit(now, 1, &mut transmit_buffer) else {
                break;
            };
            send_datagram(
                local_port,
                transmit.destination,
                &transmit_buffer[..transmit.size],
            );
        }

        if let Some(error) = error {
            break Err(error);
        }
        if response_complete {
            break Ok(response);
        }

        if receive_request.is_none() {
            request_id += 1;
            receive_request = Some(request_id);
            udp::emit_next_incoming_on_port_request_with_id(
                request_id,
                &udp::NextIncomingOnPortRequest {
                    tag: (),
                    local_port,
                },
            );
        }
        // Timers can't be cancelled. If the timeout of the connection is now later than what
        // has been asked for, the response is simply received too early, and a new request is
        // then sent. If it is now earlier, a new request is sent, and the response to the
        // previous one will be ignored.
        if let Some(timeout) = connection.poll_timeout()
            && timeout_request.is_none_or(|(_, answered_at)| timeout < answered_at)
        {
            request_id += 1;
            timeout_request = Some((request_id, timeout));
            timer::emit_wake_up_in_request_with_id(
                request_id,
                &timer::WakeUpInRequest {
                    tag: (),
                    nanoseconds: u64::try_from(timeout.saturating_duration_since(now).as_nanos())
                        .unwrap_or(u64::MAX),
                },
            );
        }

        let (id, message) = next_response();
        now = Instant::now();
        if timeout_request.is_some_and(|(timeout_id, _)| timeout_id == id) {
            timeout_request = None;
            continue;
        }
        if receive_request != Some(id) {
            continue;
        }
        receive_request = None;

        // The ports are at most 65535, as otherwise the decoding fails.
        let (remote, payload) = match udp::NextIncomingOnPortResponse::decode(&message) {
            Ok(udp::NextIncomingOnPortResponse::UdpIpv4Message(datagram)) => (
                SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(datagram.remote_address)),
                    u16::try_from(datagram.remote_port).unwrap_or_else(|_| unreachable!()),
                ),
                datagram.payload,
            ),
            Ok(udp::NextIncomingOnPortResponse::UdpIpv6Message(datagram)) => (
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(datagram.remote_address)),
                    u16::try_from(datagram.remote_port).unwrap_or_else(|_| unreachable!()),
                ),
                datagram.payload,
            ),
            // The port is never unbound, and the handler of the interface always sends valid
            // responses.
            _ => unreachable!(),
        };
        transmit_buffer.clear();
        match endpoint.handle(
            now,
            remote,
            None,
            None,
            bytes::BytesMut::from(payload),
            &mut transmit_buffer,
        ) {
            Some(quinn_proto::DatagramEvent::ConnectionEvent(_, event)) => {
                connection.handle_event(event);
            }
            Some(quinn_proto::DatagramEvent::NewConnection(incoming)) => {
                endpoint.ignore(incoming);
            }
            Some(quinn_proto::DatagramEvent::Response(transmit)) => send_datagram(
                local_port,
                transmit.destination,
                &transmit_buffer[..transmit.size],
            ),
            None => {}
        }
    };

    let response = match outcome {
        Ok(response) => response,
        Err(error) => {
            test::emit_hello_request_with_id(
                u32::MAX,
                &test::HelloRequest(&format!("http3-test: {error}")),
            );
            return;
        }
    };

    // The response is a list of frames, each made of a type, a length, and a payload. The
    // `HEADERS` frames (type 1) contain the headers and the `DATA` frames (type 0) the body.
    // The frames of other types must be ignored.
    let mut remaining_response = &response[..];
    // Status code of the response, if a `HEADERS` frame has been found and if its status code
    // could be decoded.
    let mut status = None::<u16>;
    let mut headers_found = false;
    let mut body = Vec::new();
    while !remaining_response.is_empty() {
        let Some((frame_type, payload, after_frame)) =
            decode_varint(remaining_response).and_then(|(frame_type, after_type)| {
                let (length, after_length) = decode_varint(after_type)?;
                let (payload, after_frame) =
                    after_length.split_at_checked(usize::try_from(length).ok()?)?;
                Some((frame_type, payload, after_frame))
            })
        else {
            test::emit_hello_request_with_id(
                u32::MAX,
                &test::HelloRequest("http3-test: the response is truncated"),
            );
            return;
        };
        remaining_response = after_frame;

        if frame_type == 0 {
            body.extend_from_slice(payload);
            continue;
        }
        // The `HEADERS` frames found after the headers of the response contain trailers.
        if frame_type != 1 || headers_found {
            continue;
        }

        // The headers start with two zeroes, as the dynamic table isn't used. The status code
        // is the value of the `:status` header, which is always the first field line.
        let frame_status = match *payload {
            // The field line is an entry of the static table: two bits set, followed with the
            // index of the entry on 6 bits, then one more byte if the index is 63 or more.
            [0, 0, line, ref after_line @ ..] if line & 0xc0 == 0xc0 => {
                match (line & 0x3f, after_line.first()) {
                    (24, _) => Some(103),
                    (25, _) => Some(200),
                    (26, _) => Some(304),
                    (27, _) => Some(404),
                    (28, _) => Some(503),
                    (63, Some(0)) => Some(100),
                    (63, Some(1)) => Some(204),
                    (63, Some(2)) => Some(206),
                    (63, Some(3)) => Some(302),
                    (63, Some(4)) => Some(400),
                    (63, Some(5)) => Some(403),
                    (63, Some(6)) => Some(421),
                    (63, Some(7)) => Some(425),
                    (63, Some(8)) => Some(500),
                    _ => None,
                }
            }
            // The name of the field line is the name of an entry of the static table, which is
            // one of the entries above and thus has an index of 15 or more, encoded as two
            // bytes whose second one is the index minus 15. The first byte is `0x7f` rather
            // than `0x5f` if intermediaries must not compress this header. The name is followed
            // with the length of the value, on 7 bits, and the value, which is made of digits.
            [
                0,
                0,
                0x5f | 0x7f,
                9..=13 | 48..=56,
                value_head,
                ref after_head @ ..,
            ] => {
                let value = after_head.get(..usize::from(value_head & 0x7f));
                if value_head & 0x80 == 0 {
                    value
                        .and_then(|value| core::str::from_utf8(value).ok())
                        .and_then(|value| value.parse::<u16>().ok())
                } else {
                    // The value is encoded with the Huffman code of HPACK, where `0`, `1`,
                    // and `2` are the 5 bits `00000`, `00001`, and `00010`, and `3` to `9` are
                    // the 6 bits `011001` to `011111`. The bits are read from the most
                    // significant bit of each byte, and the last byte is padded with ones.
                    // `buffer` contains in its lowest `buffer_len` bits the bits that have
                    // been read and not decoded yet.
                    let mut buffer = 0u32;
                    let mut buffer_len = 0u32;
                    let mut decoded = Some(0u16);
                    for byte in value.unwrap_or(&[]) {
                        buffer = (buffer << 8) | u32::from(*byte);
                        buffer_len += 8;
                        // At most 7 bits are left in the buffer after this loop, except if
                        // the buffer starts with something else than a digit or the padding.
                        loop {
                            let (digit, digit_len) = match (
                                (buffer >> (buffer_len - 5)) & 0x1f,
                                (buffer >> buffer_len.saturating_sub(6)) & 0x3f,
                            ) {
                                (digit @ 0..=2, _) => (digit, 5),
                                (_, code @ 0x19..=0x1f) if buffer_len >= 6 => (code - 0x16, 6),
                                _ => break,
                            };
                            buffer_len -= digit_len;
                            decoded = decoded
                                .and_then(|decoded| decoded.checked_mul(10))
                                .zip(u16::try_from(digit).ok())
                                .and_then(|(decoded, digit)| decoded.checked_add(digit));
                            if buffer_len < 5 {
                                break;
                            }
                        }
                        if buffer_len >= 8 {
                            decoded = None;
                            break;
                        }
                    }
                    decoded.filter(|_| {
                        value.is_some_and(|value| !value.is_empty())
                            && buffer.trailing_ones() >= buffer_len
                    })
                }
            }
            _ => None,
        };
        // A response can start with informational responses, which only have headers, before
        // the actual response.
        if !frame_status.is_some_and(|status| (100..200).contains(&status)) {
            status = frame_status;
            headers_found = true;
        }
    }

    match (headers_found, status) {
        (true, Some(200)) => test::emit_hello_request_with_id(
            u32::MAX,
            &test::HelloRequest(&String::from_utf8_lossy(&body)),
        ),
        (true, Some(status)) => test::emit_hello_request_with_id(
            u32::MAX,
            &test::HelloRequest(&format!(
                "http3-test: the server has answered with the status code {status}"
            )),
        ),
        (true, None) => test::emit_hello_request_with_id(
            u32::MAX,
            &test::HelloRequest("http3-test: failed to decode the status code of the response"),
        ),
        (false, _) => test::emit_hello_request_with_id(
            u32::MAX,
            &test::HelloRequest("http3-test: the response doesn't have any header"),
        ),
    }
}

/// Waits for the response to one of the requests sent by this program, and returns the
/// identifier of that request and the response.
///
/// Messages that are neither responses nor failures are ignored.
///
/// # Panic
///
/// Panics if a message isn't in the format that the executor is supposed to use, or if a request
/// has failed.
fn next_response() -> (u32, Vec<u8>) {
    loop {
        // The lock is released at the end of this statement.
        let Ok(foreign_message) = FOREIGN_MESSAGES
            .lock()
            .map(|mut foreign_messages| foreign_messages.pop_front())
        else {
            // The program has a single thread, which never panics while holding the lock.
            unreachable!()
        };
        let message = match foreign_message {
            Some(message) => message,
            None => {
                let mut buffer = vec![0u8; 2048];
                loop {
                    // SAFETY: the pointer and length designate a valid buffer.
                    let len = unsafe { wait_for_message(buffer.as_mut_ptr(), buffer.len()) };
                    if len <= buffer.len() {
                        buffer.truncate(len);
                        break;
                    }
                    buffer.resize(len, 0);
                }
                buffer
            }
        };

        // A message is a sequence of four CBOR items: the public key of the sender as a byte
        // string, the kind of message, the identifier of the request, and the message itself
        // as a byte string. The kind of message of a response is 2, and the ones of a request
        // that has failed are 5 and 6.
        let Some(((0, kind), after_kind)) = cbor_head(&message)
            .filter(|(head, _)| *head == (2, 32))
            .and_then(|(_, after_head)| after_head.get(32..))
            .and_then(cbor_head)
        else {
            panic!()
        };
        assert!(kind != 5 && kind != 6);
        if kind != 2 {
            continue;
        }
        let Some((id, response)) = cbor_head(after_kind).and_then(|(id_head, after_id)| {
            let ((2, response_len), response) = cbor_head(after_id)? else {
                return None;
            };
            let (0, id) = id_head else { return None };
            if u64::try_from(response.len()).ok() != Some(response_len) {
                return None;
            }
            Some((u32::try_from(id).ok()?, response))
        }) else {
            panic!()
        };
        return (id, response.to_vec());
    }
}

/// Decodes the head of the CBOR item found at the start of `data`. Returns the major type of
/// the item and the argument of its head, followed with what follows the head in `data`.
///
/// Returns `None` if `data` doesn't start with the head of an item of definite length.
fn cbor_head(data: &[u8]) -> Option<((u8, u64), &[u8])> {
    let (initial, after_initial) = data.split_first()?;
    let argument_len = match initial & 0x1f {
        argument @ 0..=23 => return Some(((initial >> 5, u64::from(argument)), after_initial)),
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => return None,
    };
    let (argument, after_head) = after_initial.split_at_checked(argument_len)?;
    let argument = argument
        .iter()
        .fold(0, |argument, byte| (argument << 8) | u64::from(*byte));
    Some(((initial >> 5, argument), after_head))
}

/// Sends a UDP datagram from `local_port`, which must be bound by this program.
fn send_datagram(local_port: u64, destination: SocketAddr, payload: &[u8]) {
    match destination {
        SocketAddr::V4(destination) => udp::emit_udp_ipv4_message(&udp::UdpIpv4Message {
            tag: (),
            local_port,
            remote_address: destination.ip().octets(),
            remote_port: u64::from(destination.port()),
            payload,
        }),
        SocketAddr::V6(destination) => udp::emit_udp_ipv6_message(&udp::UdpIpv6Message {
            tag: (),
            local_port,
            remote_address: destination.ip().octets(),
            remote_port: u64::from(destination.port()),
            payload,
        }),
    }
}

/// Returns the offset of what follows the domain name found at `offset` in the DNS message
/// `message`. The returned offset can be out of bounds.
///
/// Returns `None` if the name is truncated.
fn skip_dns_name(message: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        match *message.get(offset)? {
            0 => return Some(offset + 1),
            // Pointer to the rest of the name, on two bytes.
            len if len >= 0xc0 => return Some(offset + 2),
            len => offset += 1 + usize::from(len),
        }
    }
}

/// Decodes the variable-length integer, as defined by QUIC, found at the start of `data`.
/// Returns the integer and what follows it in `data`.
///
/// Returns `None` if the integer is truncated.
fn decode_varint(data: &[u8]) -> Option<(u64, &[u8])> {
    // The two highest bits of the first byte indicate the length of the integer.
    let first = *data.first()?;
    let (bytes, after_integer) = data.split_at_checked(1 << (first >> 6))?;
    let integer = bytes
        .iter()
        .skip(1)
        .fold(u64::from(first & 0x3f), |integer, byte| {
            (integer << 8) | u64::from(*byte)
        });
    Some((integer, after_integer))
}
