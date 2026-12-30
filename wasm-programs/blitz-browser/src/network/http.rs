// Copyright 2026  Pierre Krieger

//! Decodes the responses of HTTP/1.1 servers.

mod tests;

use alloc::{borrow::ToOwned as _, string::String, vec::Vec};

/// Response of a server.
#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    /// Status code, for example 200.
    pub status: u16,
    /// Names and values of the headers, in the order in which they have been received.
    pub headers: Vec<(String, String)>,
    /// Content of the response.
    pub body: Vec<u8>,
}

impl Response {
    /// Returns the value of the first header with this name, if any.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| &**value)
    }
}

/// Decodes a response progressively, as data is received.
pub struct Decoder {
    /// Data that has been received and hasn't been decoded yet.
    buffer: Vec<u8>,
    /// What has been decoded so far. Doesn't contain anything meaningful before the headers have
    /// been received.
    response: Response,
    /// What is expected next.
    state: State,
    /// `true` if the server has indicated that it closes the connection after the response.
    close_after: bool,
    /// `true` if some data has been received.
    data_received: bool,
}

/// See [`Decoder::state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Status and headers.
    Head,
    /// Part of the body with the given length, after which the response is finished.
    Body(u64),
    /// Body that ends when the server closes the connection.
    BodyUntilEnd,
    /// Size of the next chunk.
    ChunkSize,
    /// Rest of a chunk, with the given length.
    Chunk(u64),
    /// Line break that follows a chunk.
    ChunkEnd,
    /// Headers that follow the last chunk.
    Trailers,
    /// The response is finished.
    Finished,
}

/// The server has sent something that isn't a valid HTTP response, that is too large, or that is
/// truncated.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidResponseError;

impl Decoder {
    /// Starts decoding a new response.
    #[inline]
    pub fn new() -> Self {
        Decoder {
            buffer: Vec::new(),
            response: Response {
                status: 0,
                headers: Vec::new(),
                body: Vec::new(),
            },
            state: State::Head,
            close_after: false,
            data_received: false,
        }
    }

    /// Returns `true` if nothing has been received yet.
    #[inline]
    pub fn is_empty(&self) -> bool {
        !self.data_received
    }

    /// Returns `true` if the response is complete.
    #[inline]
    pub fn is_finished(&self) -> bool {
        self.state == State::Finished
    }

    /// Returns `true` if another request can be sent on the same connection.
    #[inline]
    pub fn can_reuse_connection(&self) -> bool {
        self.is_finished() && !self.close_after && self.buffer.is_empty()
    }

    /// Returns the response.
    ///
    /// # Panic
    ///
    /// Panics if the response isn't complete.
    pub fn into_response(self) -> Response {
        assert!(self.is_finished());
        self.response
    }

    /// Must be called when the server has sent some data.
    pub fn on_data(&mut self, data: &[u8]) -> Result<(), InvalidResponseError> {
        self.buffer.extend_from_slice(data);
        self.data_received |= !data.is_empty();
        // Number of bytes at the start of the buffer that have been decoded.
        let mut decoded = 0;

        while self.state != State::Finished {
            let available = &self.buffer[decoded..];
            match self.state {
                State::Head => {
                    let mut headers = [httparse::EMPTY_HEADER; 128];
                    let mut head = httparse::Response::new(&mut headers);
                    let len = match head.parse(available) {
                        Ok(httparse::Status::Complete(len)) => len,
                        Ok(httparse::Status::Partial) if available.len() <= 256 * 1024 => break,
                        _ => return Err(InvalidResponseError),
                    };
                    let Some(status) = head.code else {
                        // Always present after a successful parsing.
                        unreachable!()
                    };
                    let version = head.version;
                    let headers = head
                        .headers
                        .iter()
                        .map(|header| {
                            (
                                header.name.to_owned(),
                                String::from_utf8_lossy(header.value).into_owned(),
                            )
                        })
                        .collect::<Vec<_>>();
                    decoded += len;
                    // Informational responses are followed with the actual response.
                    if (100..200).contains(&status) {
                        continue;
                    }
                    self.response = Response {
                        status,
                        headers,
                        body: Vec::new(),
                    };

                    let connection = self.response.header("connection").unwrap_or_default();
                    self.close_after = if version == Some(0) {
                        !connection.eq_ignore_ascii_case("keep-alive")
                    } else {
                        connection
                            .split(',')
                            .any(|option| option.trim().eq_ignore_ascii_case("close"))
                    };
                    self.state = if matches!(status, 204 | 304) {
                        State::Finished
                    } else if let Some(encoding) = self.response.header("transfer-encoding") {
                        // The other encodings are never used, as the requests don't allow them.
                        if !encoding.trim().eq_ignore_ascii_case("chunked") {
                            return Err(InvalidResponseError);
                        }
                        State::ChunkSize
                    } else if let Some(length) = self.response.header("content-length") {
                        match length.trim().parse::<u64>() {
                            Ok(0) => State::Finished,
                            Ok(length) => State::Body(length),
                            Err(_) => return Err(InvalidResponseError),
                        }
                    } else {
                        self.close_after = true;
                        State::BodyUntilEnd
                    };
                }
                State::Body(remaining) | State::Chunk(remaining) => {
                    if available.is_empty() {
                        break;
                    }
                    let len = available
                        .len()
                        .min(usize::try_from(remaining).unwrap_or(usize::MAX));
                    self.response.body.extend_from_slice(&available[..len]);
                    decoded += len;
                    let remaining =
                        remaining - u64::try_from(len).unwrap_or_else(|_| unreachable!());
                    self.state = match (self.state, remaining) {
                        (State::Chunk(_), 0) => State::ChunkEnd,
                        (State::Chunk(_), _) => State::Chunk(remaining),
                        (_, 0) => State::Finished,
                        _ => State::Body(remaining),
                    };
                }
                State::BodyUntilEnd => {
                    self.response.body.extend_from_slice(available);
                    decoded = self.buffer.len();
                    break;
                }
                State::ChunkSize => match httparse::parse_chunk_size(available) {
                    Ok(httparse::Status::Complete((len, size))) => {
                        decoded += len;
                        self.state = if size == 0 {
                            State::Trailers
                        } else {
                            State::Chunk(size)
                        };
                    }
                    Ok(httparse::Status::Partial) if available.len() <= 16 * 1024 => break,
                    _ => return Err(InvalidResponseError),
                },
                State::ChunkEnd => match available {
                    [b'\r', b'\n', ..] => {
                        decoded += 2;
                        self.state = State::ChunkSize;
                    }
                    [] | [b'\r'] => break,
                    _ => return Err(InvalidResponseError),
                },
                State::Trailers => {
                    // The trailers are ignored. They end with an empty line.
                    let Some(line_len) = available.iter().position(|byte| *byte == b'\n') else {
                        if available.len() > 16 * 1024 {
                            return Err(InvalidResponseError);
                        }
                        break;
                    };
                    decoded += line_len + 1;
                    if matches!(available[..line_len], [] | [b'\r']) {
                        self.state = State::Finished;
                    }
                }
                State::Finished => unreachable!(),
            }
        }

        self.buffer.drain(..decoded);
        // Protects against a server that never stops sending.
        if self.response.body.len() > 64 * 1024 * 1024 {
            return Err(InvalidResponseError);
        }
        Ok(())
    }

    /// Must be called when the server has closed the connection. If this function succeeds, the
    /// response is finished.
    pub fn on_end(&mut self) -> Result<(), InvalidResponseError> {
        if !matches!(self.state, State::BodyUntilEnd | State::Finished) {
            return Err(InvalidResponseError);
        }
        self.state = State::Finished;
        Ok(())
    }
}
