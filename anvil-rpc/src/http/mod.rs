//! Hand-rolled HTTP/1.1 exchange over one std TCP stream.
//!
//! - Exactly what Bitcoin Core's RPC server speaks: one POST with
//!   Content-Length framing, one reply with Content-Length framing, one
//!   connection, closed after the exchange (`Connection: close`).
//! - Content-Length is the ONLY accepted framing. Chunked transfer is
//!   refused with a typed error, never misread: Core uses Content-Length,
//!   so a chunked reply means the peer is not the node we configured.
//! - No TLS: the assumption is loopback or a user-controlled private
//!   transport (VPN/Tor), per the threat model. Remote plaintext RPC would
//!   put credentials on the wire; that is a tunneling decision the user
//!   makes, not one this client makes for them.
//! - Hard caps on head size and declared body size: a hostile or broken
//!   node cannot drive an unbounded allocation (threat model, adversarial
//!   input).
//! - Every read/write is bounded by one shared deadline (the config's
//!   timeout), counted from the call.

use crate::clock::Clock;
use crate::error::{Phase, TransportError};
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::TcpStream;
use std::time::Instant;

/// Response-head cap: Core's replies carry small header sets; 64 KiB is
/// orders of magnitude above that and far below an allocation concern.
const HEAD_CAP: usize = 64 * 1024;

/// Response-body cap: a verbose transaction reply for a maximal-weight
/// transaction stays in the low megabytes; 64 MiB covers it with room while
/// bounding a hostile `Content-Length`.
const BODY_CAP: u64 = 64 * 1024 * 1024;

/// Read granularity per deadline-bounded read call.
const READ_CHUNK: usize = 4096;

/// One outgoing request's parts. The authorization value is a pre-built
/// header value, built per request by the credential type and dropped with
/// this struct.
pub struct HttpRequest<'a> {
    /// The Host header value (`host:port`).
    pub host_header: &'a str,
    /// The Authorization header value (`Basic <base64>`).
    pub authorization: &'a str,
    /// The request body (the serialized JSON-RPC request).
    pub body: &'a [u8],
}

/// One parsed reply: the HTTP status and the exact body bytes.
#[derive(Debug)]
pub struct HttpResponse {
    /// The HTTP status code.
    pub status: u16,
    /// The body bytes, exactly Content-Length long.
    pub body: Vec<u8>,
}

/// Runs one request/response exchange on an already-connected stream under
/// the shared deadline.
pub fn exchange(
    stream: &mut TcpStream,
    request: HttpRequest<'_>,
    deadline: Instant,
    clock: &impl Clock,
) -> Result<HttpResponse, TransportError> {
    let head = build_head(
        request.host_header,
        request.authorization,
        request.body.len(),
    )?;
    write_all(stream, &head, deadline, clock)?;
    write_all(stream, request.body, deadline, clock)?;

    let head_end = read_head(stream, deadline, clock)?;
    let head_text = std::str::from_utf8(&head_end.head_bytes).map_err(|_| {
        TransportError::MalformedHeaders {
            reason: "non-UTF-8 response head",
        }
    })?;
    let status = parse_status_line(head_text.lines().next().ok_or(
        TransportError::MalformedHeaders {
            reason: "empty response head",
        },
    )?)?;
    let framing = parse_framing(head_text)?;
    if framing.content_length > BODY_CAP {
        return Err(TransportError::BodyTooLarge {
            declared: framing.content_length,
            cap: BODY_CAP,
        });
    }
    let body_len =
        usize::try_from(framing.content_length).map_err(|_| TransportError::BodyTooLarge {
            declared: framing.content_length,
            cap: BODY_CAP,
        })?;
    let body = read_body(stream, head_end.carried_body, body_len, deadline, clock)?;
    Ok(HttpResponse { status, body })
}

/// Builds the request head bytes: one POST, the fixed header set, the
/// blank line terminating the head.
fn build_head(
    host_header: &str,
    authorization: &str,
    body_len: usize,
) -> Result<Vec<u8>, TransportError> {
    let content_length = u64::try_from(body_len).map_err(|_| TransportError::MalformedHeaders {
        reason: "request body larger than u64",
    })?;
    Ok(format!(
        "POST / HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: {authorization}\r\n\
         Content-Type: application/json\r\nContent-Length: {content_length}\r\n\
         Connection: close\r\n\r\n"
    )
    .into_bytes())
}

/// Deadline-bounded write; short writes cannot happen with `write_all`, and
/// a timeout surfaces as a typed Timeout, not a would-block I/O error.
fn write_all(
    stream: &mut TcpStream,
    bytes: &[u8],
    deadline: Instant,
    clock: &impl Clock,
) -> Result<(), TransportError> {
    stream
        .set_write_timeout(Some(remaining(clock, deadline, Phase::SendRequest)?))
        .map_err(|source| TransportError::Io {
            phase: Phase::SendRequest,
            source,
        })?;
    stream
        .write_all(bytes)
        .map_err(map_phase_io(Phase::SendRequest))
}

/// Reads head-and-partial-body until the head terminator appears.
fn read_head(
    stream: &mut TcpStream,
    deadline: Instant,
    clock: &impl Clock,
) -> Result<HeadEnd, TransportError> {
    let mut buffer: Vec<u8> = Vec::new();
    loop {
        if let Some(end) = find_head_end(&buffer) {
            let head_bytes = buffer[..end].to_vec();
            let carried_body = buffer[end + HEAD_TERMINATOR.len()..].to_vec();
            return Ok(HeadEnd {
                head_bytes,
                carried_body,
            });
        }
        if buffer.len() > HEAD_CAP {
            return Err(TransportError::MalformedHeaders {
                reason: "response head exceeds the 64 KiB cap",
            });
        }
        let read = deadline_bounded_read(
            stream,
            &mut buffer,
            Phase::ReadResponseHead,
            deadline,
            clock,
        )?;
        if read == 0 {
            return Err(TransportError::PeerClosed {
                phase: Phase::ReadResponseHead,
            });
        }
    }
}

/// The bytes of one completed head plus the body bytes that arrived with it.
struct HeadEnd {
    head_bytes: Vec<u8>,
    carried_body: Vec<u8>,
}

/// Position of the blank line terminating the head, if it has arrived.
fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(HEAD_TERMINATOR.len())
        .position(|window| window == HEAD_TERMINATOR)
}

/// The head terminator `\r\n\r\n`.
const HEAD_TERMINATOR: &[u8] = b"\r\n\r\n";

/// Reads body bytes until `body_len` are available across the head's
/// carried body prefix and the fresh reads.
fn read_body(
    stream: &mut TcpStream,
    mut carried: Vec<u8>,
    body_len: usize,
    deadline: Instant,
    clock: &impl Clock,
) -> Result<Vec<u8>, TransportError> {
    if carried.len() > body_len {
        // More body arrived than declared: framing lied. The head parser
        // already refused chunked; a long body is a hostile reply.
        return Err(TransportError::MalformedHeaders {
            reason: "more body bytes arrived than Content-Length declared",
        });
    }
    while carried.len() < body_len {
        let read = deadline_bounded_read(
            stream,
            &mut carried,
            Phase::ReadResponseBody,
            deadline,
            clock,
        )?;
        if read == 0 {
            return Err(TransportError::PeerClosed {
                phase: Phase::ReadResponseBody,
            });
        }
    }
    carried.truncate(body_len);
    Ok(carried)
}

/// One deadline-bounded read appended to `buffer`; read-timeout expiries
/// surface as typed Timeouts, not as would-block I/O errors.
fn deadline_bounded_read(
    stream: &mut TcpStream,
    buffer: &mut Vec<u8>,
    phase: Phase,
    deadline: Instant,
    clock: &impl Clock,
) -> Result<usize, TransportError> {
    stream
        .set_read_timeout(Some(remaining(clock, deadline, phase)?))
        .map_err(|source| TransportError::Io { phase, source })?;
    let start = buffer.len();
    buffer.resize(start + READ_CHUNK, 0);
    match stream.read(&mut buffer[start..]) {
        Ok(read) => {
            buffer.truncate(start + read);
            Ok(read)
        }
        Err(source) => {
            buffer.truncate(start);
            Err(map_phase_io(phase)(source))
        }
    }
}

/// Remaining deadline as a settable socket timeout; an expired deadline is
/// a typed Timeout for the named phase. Shared with the client's connect
/// phase so the deadline rule lives in exactly one place.
pub fn remaining(
    clock: &impl Clock,
    deadline: Instant,
    phase: Phase,
) -> Result<std::time::Duration, TransportError> {
    let remaining = deadline
        .checked_duration_since(clock.monotonic_now())
        .unwrap_or_default();
    if remaining.is_zero() {
        return Err(TransportError::Timeout { phase });
    }
    Ok(remaining)
}

/// Maps a socket I/O error: a timeout-kind error is the deadline expiring,
/// everything else is I/O in the named phase.
fn map_phase_io(phase: Phase) -> impl Fn(std::io::Error) -> TransportError {
    move |source| match source.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => TransportError::Timeout { phase },
        _ => TransportError::Io { phase, source },
    }
}

/// The parsed framing headers of one reply.
struct Framing {
    content_length: u64,
}

/// Parses the status line into the numeric code.
fn parse_status_line(line: &str) -> Result<u16, TransportError> {
    let mut fields = line.split_whitespace();
    let _version = fields.next().ok_or(TransportError::MalformedHeaders {
        reason: "empty status line",
    })?;
    let status = fields.next().ok_or(TransportError::MalformedHeaders {
        reason: "status line has no status code",
    })?;
    status
        .parse::<u16>()
        .map_err(|_| TransportError::MalformedHeaders {
            reason: "status code is not a number",
        })
}

/// Scans the head's header lines for the framing facts: Content-Length is
/// required, chunked transfer is refused.
fn parse_framing(head_text: &str) -> Result<Framing, TransportError> {
    let mut content_length: Option<u64> = None;
    for line in head_text.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "transfer-encoding" && value.eq_ignore_ascii_case("chunked") {
            return Err(TransportError::ChunkedUnsupported);
        }
        if name == "content-length" {
            content_length = Some(
                value
                    .parse()
                    .map_err(|_| TransportError::MalformedHeaders {
                        reason: "Content-Length is not a number",
                    })?,
            );
        }
    }
    let content_length = content_length.ok_or(TransportError::ContentLengthMissing)?;
    Ok(Framing { content_length })
}

#[cfg(test)]
mod tests;
