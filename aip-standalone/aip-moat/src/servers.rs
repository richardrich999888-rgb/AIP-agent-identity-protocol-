//! Loopback HTTP endpoints the agent's tools talk to.
//!
//! Real TCP listeners on 127.0.0.1 with an ephemeral port. Each answers
//! every request with a fixed body and counts what it received, so a run
//! can state independently of the observer whether a request actually
//! arrived (ground truth for the test, never evidence in the bundle).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Largest request body a test endpoint reads, in bytes.
const MAX_BODY: usize = 64 * 1024;
/// Largest header block, in lines.
const MAX_HEADER_LINES: usize = 64;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// A running loopback endpoint.
pub struct Endpoint {
    pub addr: SocketAddrV4,
    received: Arc<AtomicUsize>,
    /// SHA-256 of each complete request body, in arrival order.
    digests: Arc<Mutex<Vec<[u8; 32]>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Endpoint {
    /// Bind an ephemeral loopback port and answer every request with `body`.
    pub fn start(body: &'static str) -> std::io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = match listener.local_addr()? {
            std::net::SocketAddr::V4(a) => a,
            std::net::SocketAddr::V6(_) => {
                return Err(std::io::Error::other("expected an IPv4 listener"))
            }
        };
        let received = Arc::new(AtomicUsize::new(0));
        let digests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (r, d, s) = (received.clone(), digests.clone(), stop.clone());
        let handle = std::thread::spawn(move || {
            for conn in listener.incoming() {
                if s.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = conn {
                    if let Ok(digest) = serve_one(stream, body) {
                        if let Ok(mut v) = d.lock() {
                            v.push(digest);
                        }
                        r.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });
        Ok(Self {
            addr,
            received,
            digests,
            stop,
            handle: Some(handle),
        })
    }

    /// How many complete requests this endpoint has answered.
    pub fn received(&self) -> usize {
        self.received.load(Ordering::SeqCst)
    }

    /// SHA-256 of every request body answered so far, in arrival order.
    /// Ground truth about the bytes that arrived; never evidence.
    pub fn received_digests(&self) -> Vec<[u8; 32]> {
        self.digests.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the accept loop so it can see the flag.
        let _ = TcpStream::connect_timeout(&self.addr.into(), Duration::from_millis(200));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Answer one request and return the SHA-256 of its body.
fn serve_one(stream: TcpStream, body: &str) -> std::io::Result<[u8; 32]> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Err(std::io::Error::other("empty connection"));
    }
    let mut content_length = 0usize;
    for _ in 0..MAX_HEADER_LINES {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0).min(MAX_BODY);
            }
        }
    }
    let mut sink = vec![0u8; content_length];
    reader.read_exact(&mut sink)?;
    let digest = aip_crypto::sha256(&sink);
    let mut out = stream;
    write!(
        out,
        "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )?;
    out.flush()?;
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_and_counts_a_request() {
        let ep = Endpoint::start("hello").unwrap();
        let mut s = TcpStream::connect(ep.addr).unwrap();
        s.write_all(b"POST /x HTTP/1.0\r\nContent-Length: 3\r\n\r\nabc")
            .unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).unwrap();
        assert!(reply.ends_with("\r\n\r\nhello"), "{reply}");
        // The counter is bumped after the reply is flushed; allow it to land.
        for _ in 0..50 {
            if ep.received() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(ep.received(), 1);
        assert_eq!(ep.received_digests(), vec![aip_crypto::sha256(b"abc")]);
    }

    #[test]
    fn a_connection_that_sends_nothing_is_not_counted() {
        let ep = Endpoint::start("x").unwrap();
        drop(TcpStream::connect(ep.addr).unwrap());
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(ep.received(), 0);
        assert!(ep.received_digests().is_empty());
    }

    #[test]
    fn an_empty_body_is_recorded_as_the_digest_of_nothing() {
        let ep = Endpoint::start("x").unwrap();
        let mut s = TcpStream::connect(ep.addr).unwrap();
        s.write_all(b"GET /d HTTP/1.0\r\n\r\n").unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).unwrap();
        for _ in 0..50 {
            if ep.received() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(ep.received_digests(), vec![aip_crypto::sha256(b"")]);
    }
}
