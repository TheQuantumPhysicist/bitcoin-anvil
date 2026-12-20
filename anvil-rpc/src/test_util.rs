//! Test-only helpers: the scripted mock JSON-RPC node over std TCP, plus
//! the deterministic-RNG fixtures the workspace tests share.

use randomness::distributions::{Alphanumeric, Distribution, StandardUniform};
use randomness::{Rng, make_true_rng, test_rng};
use rstest::fixture;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Fresh-entropy seed drawn each run; feed it to `rng_from` for a
/// reproducible ChaCha stream. `#[trace]` on the rstest that takes it prints
/// the seed when the test fails.
#[fixture]
pub fn random_seed() -> u64 {
    StandardUniform.sample(&mut make_true_rng())
}

/// Deterministic ChaCha20 stream from a fixed seed.
pub fn rng_from(seed: u64) -> impl Rng {
    test_rng(seed)
}

/// Uniform random value from the inclusive-exclusive range `0..bound`.
pub fn random_below(rng: &mut impl Rng, bound: usize) -> usize {
    use randomness::distributions::uniform::SampleRange;
    (0..bound).sample_single(rng).unwrap()
}

/// A random printable-ASCII string of `len` characters (credential bodies).
pub fn random_ascii_string(rng: &mut impl Rng, len: usize) -> String {
    (0..len)
        .map(|_| char::from(Alphanumeric.sample(rng)))
        .collect()
}

/// One request the mock received, with the facts the tests assert on. The
/// head's headers are kept whole; the body is the raw JSON-RPC request.
#[derive(Debug, Clone)]
pub struct RecordedRequest {
    /// The full Authorization header value.
    pub authorization: String,
    /// The raw request body bytes (JSON-RPC request text for the client's
    /// own calls; arbitrary bytes for framing tests).
    pub body: Vec<u8>,
}

impl RecordedRequest {
    /// The request body as lossy text, for `contains` assertions over the
    /// JSON-RPC calls (which are UTF-8 by construction).
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

/// The scripted reply for one request: a status line plus a body. Headers
/// are fixed (Content-Length framing) plus optional extras; a reply script
/// that needs to violate framing adds its own headers here.
#[derive(Debug, Clone)]
pub struct ScriptedReply {
    /// The HTTP status to answer with.
    pub status: u16,
    /// Extra response headers, each already terminated with \r\n.
    pub extra_headers: String,
    /// The response body bytes (raw: framing tests need non-UTF-8 too).
    pub body: Vec<u8>,
}

impl ScriptedReply {
    /// One canned success reply.
    pub fn ok(body: &str) -> Self {
        Self {
            status: 200,
            extra_headers: String::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    /// One canned reply with extra raw headers.
    pub fn with_headers(status: u16, extra_headers: &str, body: &str) -> Self {
        Self {
            status,
            extra_headers: extra_headers.to_owned(),
            body: body.as_bytes().to_vec(),
        }
    }

    /// One canned reply with a raw byte body.
    pub fn with_bytes(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            extra_headers: String::new(),
            body,
        }
    }
}

/// The scripted mock node: an accept loop that records every request and
/// answers with the script's reply. The script sees requests sequentially;
/// the client under test opens one connection per call, so request order
/// is deterministic for single-threaded callers.
pub struct MockNode {
    /// The address to point a client at.
    pub addr: SocketAddr,
    /// Every request received so far, in arrival order.
    pub requests: Arc<Mutex<Vec<RecordedRequest>>>,
    _handle: JoinHandle<()>,
}

impl MockNode {
    /// Spawns the mock: one accept loop, one reply per request, replies
    /// chosen by the script.
    pub fn spawn(
        script: impl Fn(&RecordedRequest) -> ScriptedReply + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let requests: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let request_log = requests.clone();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let request = read_request(&mut stream);
                request_log.lock().unwrap().push(request.clone());
                let reply = script(&request);
                let response = format!(
                    "HTTP/1.1 {} OK\r\n{}Content-Length: {}\r\n\r\n",
                    reply.status,
                    reply.extra_headers,
                    reply.body.len()
                )
                .into_bytes();
                stream.write_all(&response).unwrap();
                stream.write_all(&reply.body).unwrap();
                stream.flush().unwrap();
            }
        });
        Self {
            addr,
            requests,
            _handle: handle,
        }
    }

    /// Spawns a mock that answers every request with one canned reply.
    pub fn canned(reply: ScriptedReply) -> Self {
        Self::spawn(move |_| reply.clone())
    }

    /// The requests received so far.
    pub fn received(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

/// Reads one full HTTP request from the mock's side: head to the blank
/// line, then exactly Content-Length body bytes.
fn read_request(stream: &mut TcpStream) -> RecordedRequest {
    let mut buffer: Vec<u8> = Vec::new();
    let head_end = loop {
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "mock saw a closed connection before a full head");
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
    };
    let head = String::from_utf8(buffer[..head_end].to_vec()).unwrap();
    let content_length: usize = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())?
        })
        .expect("the client always sends Content-Length");
    while buffer.len() - head_end - 4 < content_length {
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "mock saw a closed connection mid-body");
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body = buffer[head_end + 4..].to_vec();
    let authorization = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("authorization")
                .then(|| value.trim().to_owned())
        })
        .expect("the client always sends Authorization");
    RecordedRequest {
        authorization,
        body,
    }
}

/// Binds a one-shot peer that answers with RAW reply bytes verbatim (no
/// framing added), after consuming one full request. For tests that script
/// malformed or hostile HTTP framing.
pub fn raw_peer(reply: Vec<u8>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _request = read_request(&mut stream);
        stream.write_all(&reply).unwrap();
        stream.flush().unwrap();
    });
    addr
}

/// Builds a success envelope body around a literal result JSON.
pub fn rpc_success(result_json: &str) -> String {
    format!("{{\"result\":{result_json},\"error\":null,\"id\":\"anvil-rpc\"}}")
}

/// Builds an error-envelope body with the given code and message.
pub fn rpc_error(code: i64, message: &str) -> String {
    format!(
        "{{\"result\":null,\"error\":{{\"code\":{code},\"message\":\"{message}\"}},\"id\":\"anvil-rpc\"}}"
    )
}
