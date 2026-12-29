//! Deliberately narrow loopback HTTP/1.1 transport. One request per connection.
use crate::{now, AppResult, Gateway, BAD};
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
const JSON: &str = "application/json";
pub const LIMIT: usize = 4096;
struct Server {
    gateway: Mutex<Gateway>,
    host: String,
    demo: Option<String>,
    public_origin: Option<String>,
    production: bool,
    rate: Mutex<RateWindow>,
}
#[derive(Default)]
struct RateWindow {
    start: Option<std::time::Instant>,
    total: u32,
    keys: HashMap<String, u32>,
}
impl RateWindow {
    fn admit(&mut self, key: &str) -> bool {
        let current = std::time::Instant::now();
        if self
            .start
            .is_none_or(|start| current.duration_since(start) >= Duration::from_secs(60))
        {
            self.start = Some(current);
            self.total = 0;
            self.keys.clear();
        }
        if self.total >= 600 {
            return false;
        }
        self.total += 1;
        let count = self.keys.entry(crate::platform::digest(key)).or_default();
        *count += 1;
        *count <= 120
    }
}
fn respond(stream: &mut TcpStream, status: u16, mime: &str, body: &str) {
    let label = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        _ => "Unavailable",
    };
    let headers=format!("HTTP/1.1 {status} {label}\r\nContent-Type: {mime}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'\r\n\r\n",body.len());
    let _ = stream
        .write_all(headers.as_bytes())
        .and_then(|_| stream.write_all(body.as_bytes()));
}
// A rejected request may still have a body in flight. A full close with
// unread data can reset the connection before the error reaches the client.
// Only workers drain input. The accept loop must stay available under load.
fn finish_rejection(stream: &mut TcpStream) {
    if stream.shutdown(std::net::Shutdown::Write).is_err() {
        return;
    }
    let until = std::time::Instant::now() + Duration::from_millis(150);
    let mut discard = [0u8; 1024];
    let mut remaining = LIMIT;
    while remaining != 0 {
        let wait = until.saturating_duration_since(std::time::Instant::now());
        if wait.is_zero() || stream.set_read_timeout(Some(wait)).is_err() {
            break;
        }
        let cap = remaining.min(discard.len());
        match stream.read(&mut discard[..cap]) {
            Ok(0) | Err(_) => break,
            Ok(n) => remaining -= n,
        }
    }
}

pub fn valid_https_origin(origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    // Only a DNS hostname, optionally with a numeric TCP port. No userinfo/path/query.
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, None), |(h, p)| (h, Some(p)));
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && port.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n != 0))
}
impl Server {
    fn dispatch(&self, stream: &mut TcpStream) -> AppResult<(&'static str, String)> {
        let mut input = Vec::new();
        let mut buf = [0u8; 2048];
        let started = std::time::Instant::now();
        let split = loop {
            if input.len() >= 16384 || started.elapsed() > Duration::from_secs(5) {
                return Err(BAD);
            }
            let n = stream.read(&mut buf).map_err(|_| BAD)?;
            if n == 0 {
                return Err(BAD);
            }
            let pos = input.len().saturating_sub(3);
            input.extend_from_slice(&buf[..n]);
            if let Some(index) = input[pos..].windows(4).position(|s| s == b"\r\n\r\n") {
                break pos + index;
            }
        };
        if split > 16384 {
            return Err(BAD);
        }
        let head = std::str::from_utf8(&input[..split]).map_err(|_| BAD)?;
        let mut lines = head.split("\r\n");
        let req: Vec<_> = lines.next().ok_or(BAD)?.split(' ').collect();
        let [method, path, "HTTP/1.1"] = req.as_slice() else {
            return Err(BAD);
        };
        let mut headers = HashMap::new();
        for line in lines {
            let (name, v) = line.split_once(':').ok_or(BAD)?;
            if name.is_empty()
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || v.contains(['\r', '\n', '\0'])
                || headers
                    .insert(name.to_ascii_lowercase(), v.trim())
                    .is_some()
            {
                return Err(BAD);
            }
        }
        if headers.get("host").copied() != Some(&self.host)
            || headers.get("origin").is_some_and(|v| {
                if let Some(origin) = &self.public_origin {
                    *v != origin
                } else {
                    *v != format!("http://{}", self.host)
                }
            })
        {
            return Err((403, "invalid host or origin"));
        }
        if headers.contains_key("transfer-encoding")
            || headers.contains_key("expect")
            || headers.contains_key("upgrade")
        {
            return Err(BAD);
        }
        if *method == "GET" {
            if headers.get("content-length").is_some_and(|v| *v != "0") || input.len() != split + 4
            {
                return Err(BAD);
            }
            if *path == "/healthz" {
                return Ok((JSON, r#"{"status":"ok"}"#.to_owned()));
            }
            if *path == "/readyz" {
                let g = self.gateway.try_lock().map_err(|_| (503, "gateway busy"))?;
                g.db.ready()?;
                return Ok((JSON, r#"{"status":"ready"}"#.to_owned()));
            }
            let (mime, body) = match *path {
                "/" => ("text/html", include_str!("../web/index.html")),
                "/app.js" => ("text/javascript", include_str!("../web/app.js")),
                "/style.css" => ("text/css", include_str!("../web/style.css")),
                _ => return Err((404, "not found")),
            };
            return Ok((mime, body.into()));
        }
        let route = path.strip_prefix("/api/").ok_or((404, "not found"))?;
        if *method != "POST" {
            return Err(BAD);
        }
        if headers
            .get("content-type")
            .and_then(|t| t.split(';').next())
            != Some(JSON)
        {
            return Err((415, "JSON required"));
        }
        let length = headers.get("content-length").ok_or(BAD)?;
        if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BAD);
        }
        let n: usize = length.parse().map_err(|_| BAD)?;
        if !(1..=LIMIT).contains(&n) {
            return Err((413, "invalid length"));
        }
        let mut body = input[split + 4..].to_vec();
        if body.len() > n {
            return Err(BAD);
        }
        let used = body.len();
        body.resize(n, 0);
        let mut offset = used;
        while offset < n {
            if started.elapsed() > Duration::from_secs(5) {
                return Err(BAD);
            }
            let read = stream.read(&mut body[offset..]).map_err(|_| BAD)?;
            if read == 0 {
                return Err(BAD);
            }
            offset += read;
        }
        let raw = std::str::from_utf8(&body).map_err(|_| BAD)?;
        if route == "demo" {
            if raw.trim() != "{}" {
                return Err(BAD);
            }
            return Ok((
                JSON,
                self.demo.as_ref().map_or_else(
                    || r#"{"key":null}"#.to_string(),
                    |key| format!(r#"{{"key":"{key}"}}"#),
                ),
            ));
        }
        let key = headers
            .get("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or((401, "sign in required"))?;
        if self.production
            && !self
                .rate
                .lock()
                .map_err(|_| (503, "gateway unavailable"))?
                .admit(key)
        {
            return Err((429, "request rate exceeded"));
        }
        let g = self
            .gateway
            .lock()
            .map_err(|_| (503, "gateway unavailable"))?;
        let result = if self.production {
            g.handle_live(key, route, raw)?
        } else {
            g.handle(key, route, raw, now())?
        };
        Ok((JSON, result))
    }
}
pub fn serve(
    listener: TcpListener,
    gateway: Gateway,
    demo: Option<String>,
    public_origin: Option<String>,
    production: bool,
) {
    let server = Arc::new(Server {
        gateway: Mutex::new(gateway),
        demo,
        public_origin,
        production,
        rate: Mutex::new(RateWindow::default()),
        host: listener.local_addr().unwrap().to_string(),
    });
    let outstanding = Arc::new(AtomicUsize::new(0));
    struct Slot(Arc<AtomicUsize>);
    impl Drop for Slot {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    for mut stream in listener.incoming().flatten() {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
        if outstanding.fetch_add(1, Ordering::Relaxed) >= 32 {
            outstanding.fetch_sub(1, Ordering::Relaxed);
            respond(&mut stream, 429, JSON, r#"{"error":"busy"}"#);
            continue;
        }
        let slot = Slot(outstanding.clone());
        let server = server.clone();
        let _ = std::thread::Builder::new().spawn(move || {
            let _slot = slot;
            match server.dispatch(&mut stream) {
                Ok((mime, body)) => respond(&mut stream, 200, mime, &body),
                Err((status, why)) => {
                    respond(
                        &mut stream,
                        status,
                        JSON,
                        &format!(r#"{{"error":"{why}"}}"#),
                    );
                    finish_rejection(&mut stream);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_origin() {
        assert!(valid_https_origin("https://trust.example.com"));
        for value in [
            "http://trust.example.com",
            "https://trust.example.com/path",
            "https://u@trust.example.com",
            "https://trust.example.com:0",
            "https://trust.example.com?x",
        ] {
            assert!(!valid_https_origin(value))
        }
    }
    #[test]
    fn bounded_rate_window() {
        let mut window = RateWindow::default();
        for _ in 0..120 {
            assert!(window.admit("key-one"))
        }
        assert!(!window.admit("key-one"));
        for i in 0..479 {
            assert!(window.admit(&i.to_string()))
        }
        assert!(!window.admit("other"));
    }
}
