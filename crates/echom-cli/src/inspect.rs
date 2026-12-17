//! Local request inspector.
//!
//! Captures live in this process. Nothing here is written to disk or sent to
//! the server. The copy to the local port happens before a byte is recorded.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const BODY_CAP: usize = 64 * 1024;
const HEADER_CAP: usize = 16 * 1024;
const PENDING_CAP: usize = 256 * 1024;
const MAX_EXCHANGES: usize = 100;
const PAGE: &str = include_str!("inspect.html");

#[derive(Clone)]
pub(crate) struct Store {
    next_id: Arc<Mutex<u64>>,
    items: Arc<Mutex<VecDeque<Exchange>>>,
}

impl Store {
    fn new() -> Self {
        Self {
            next_id: Arc::new(Mutex::new(1)),
            items: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    fn push(&self, mut exchange: Exchange) {
        let mut next = self.next_id.lock().unwrap_or_else(|err| err.into_inner());
        exchange.id = *next;
        *next = next.saturating_add(1);
        drop(next);
        let mut items = self.items.lock().unwrap_or_else(|err| err.into_inner());
        if items.len() == MAX_EXCHANGES {
            items.pop_front();
        }
        items.push_back(exchange);
    }

    fn list(&self) -> Vec<Exchange> {
        let items = self.items.lock().unwrap_or_else(|err| err.into_inner());
        items.iter().rev().cloned().collect()
    }
}

/// Loopback HTTP page that shows exchanges captured by this agent.
pub struct Inspector {
    pub url: String,
    store: Store,
    task: JoinHandle<()>,
}

impl Inspector {
    pub async fn bind(addr: SocketAddr) -> anyhow::Result<Self> {
        if !addr.ip().is_loopback() {
            anyhow::bail!("the inspector only listens on a loopback address");
        }
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind the inspector on {addr}"))?;
        let bound = listener
            .local_addr()
            .context("inspector has no local address")?;
        let store = Store::new();
        let serve_store = store.clone();
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let store = serve_store.clone();
                tokio::spawn(async move {
                    let _ = handle_browser(socket, store).await;
                });
            }
        });
        Ok(Self {
            url: format!("http://{bound}"),
            store,
            task,
        })
    }

    pub(crate) fn store_handle(&self) -> Store {
        self.store.clone()
    }
}

impl Drop for Inspector {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One tunnel stream's HTTP exchanges.
pub struct Capture {
    store: Store,
    session: Session,
}

impl Capture {
    pub(crate) fn new(store: Store) -> Self {
        Self {
            store,
            session: Session::new(BODY_CAP),
        }
    }

    pub fn observe_visitor(&mut self, bytes: &[u8]) {
        for exchange in self.session.push_visitor(bytes) {
            self.store.push(exchange);
        }
    }

    pub fn observe_local(&mut self, bytes: &[u8]) {
        for exchange in self.session.push_local(bytes) {
            self.store.push(exchange);
        }
    }

    pub fn finish(mut self) {
        for exchange in self.session.finish() {
            self.store.push(exchange);
        }
    }
}

#[derive(Serialize, Clone)]
struct HeaderPair {
    name: String,
    value: String,
}

#[derive(Serialize, Clone)]
struct Exchange {
    id: u64,
    started_unix_ms: u64,
    duration_ms: u64,
    method: String,
    path: String,
    status: Option<u16>,
    websocket: bool,
    request_headers: Vec<HeaderPair>,
    response_headers: Vec<HeaderPair>,
    request_body: String,
    response_body: String,
    request_truncated: bool,
    response_truncated: bool,
}

enum Phase {
    Request,
    Response,
    Sink,
}

enum BodyKind {
    None,
    Fixed(usize),
    Chunked,
    Close,
}

enum Step {
    NeedMore,
    Continue,
    Emit,
}

struct Session {
    body_cap: usize,
    phase: Phase,
    started: Instant,
    started_unix_ms: u64,
    method: String,
    path: String,
    status: Option<u16>,
    websocket: bool,
    request_headers: Vec<HeaderPair>,
    response_headers: Vec<HeaderPair>,
    request_body: Vec<u8>,
    response_body: Vec<u8>,
    request_truncated: bool,
    response_truncated: bool,
    request_raw: Vec<u8>,
    response_raw: Vec<u8>,
    request_pending: Vec<u8>,
    response_pending: Vec<u8>,
    request_kind: BodyKind,
    response_kind: BodyKind,
    request_chunks: ChunkDecode,
    response_chunks: ChunkDecode,
}

impl Session {
    fn new(body_cap: usize) -> Self {
        Self {
            body_cap,
            phase: Phase::Request,
            started: Instant::now(),
            started_unix_ms: unix_ms(),
            method: String::new(),
            path: String::new(),
            status: None,
            websocket: false,
            request_headers: Vec::new(),
            response_headers: Vec::new(),
            request_body: Vec::new(),
            response_body: Vec::new(),
            request_truncated: false,
            response_truncated: false,
            request_raw: Vec::new(),
            response_raw: Vec::new(),
            request_pending: Vec::new(),
            response_pending: Vec::new(),
            request_kind: BodyKind::None,
            response_kind: BodyKind::None,
            request_chunks: ChunkDecode::default(),
            response_chunks: ChunkDecode::default(),
        }
    }

    fn push_visitor(&mut self, bytes: &[u8]) -> Vec<Exchange> {
        if matches!(self.phase, Phase::Sink) {
            return Vec::new();
        }
        if self.method.is_empty() && self.request_raw.is_empty() {
            self.started = Instant::now();
            self.started_unix_ms = unix_ms();
        }
        if self.request_pending.len().saturating_add(bytes.len()) > PENDING_CAP {
            self.phase = Phase::Sink;
            return Vec::new();
        }
        self.request_pending.extend_from_slice(bytes);
        self.drain()
    }

    fn push_local(&mut self, bytes: &[u8]) -> Vec<Exchange> {
        if matches!(self.phase, Phase::Sink) {
            return Vec::new();
        }
        if self.response_pending.len().saturating_add(bytes.len()) > PENDING_CAP {
            self.phase = Phase::Sink;
            return Vec::new();
        }
        self.response_pending.extend_from_slice(bytes);
        self.drain()
    }

    fn finish(&mut self) -> Vec<Exchange> {
        if matches!(self.phase, Phase::Request)
            && (!self.response_pending.is_empty() || !self.response_raw.is_empty())
        {
            self.phase = Phase::Response;
        }
        let mut found = self.drain();
        if !self.method.is_empty() && !matches!(self.phase, Phase::Sink) {
            found.push(self.take());
        }
        found
    }

    fn drain(&mut self) -> Vec<Exchange> {
        let mut found = Vec::new();
        loop {
            let step = match self.phase {
                Phase::Request => self.pull_request(),
                Phase::Response => self.pull_response(),
                Phase::Sink => {
                    self.request_pending.clear();
                    self.response_pending.clear();
                    break;
                }
            };
            match step {
                Step::NeedMore => break,
                Step::Continue => continue,
                Step::Emit => {
                    let websocket = self.websocket;
                    found.push(self.take());
                    if websocket {
                        self.phase = Phase::Sink;
                        self.request_pending.clear();
                        self.response_pending.clear();
                        break;
                    }
                }
            }
        }
        found
    }

    fn pull_request(&mut self) -> Step {
        if self.method.is_empty() {
            if self.request_pending.is_empty() && self.request_raw.is_empty() {
                return Step::NeedMore;
            }
            self.request_raw.append(&mut self.request_pending);
            if header_end(&self.request_raw).is_none() {
                if self.request_raw.len() > HEADER_CAP {
                    self.phase = Phase::Sink;
                }
                return Step::NeedMore;
            }
            return if self.parse_request() {
                Step::Continue
            } else {
                self.phase = Phase::Sink;
                Step::NeedMore
            };
        }
        self.consume_request_body()
    }

    fn parse_request(&mut self) -> bool {
        let mut storage = [httparse::EMPTY_HEADER; 64];
        let mut parsed = httparse::Request::new(&mut storage);
        let len = match parsed.parse(&self.request_raw) {
            Ok(httparse::Status::Complete(len)) => len,
            _ => return false,
        };
        self.method = parsed.method.unwrap_or("").to_string();
        if self.method.is_empty() {
            return false;
        }
        self.path = parsed.path.unwrap_or("/").to_string();
        self.request_headers = header_pairs(parsed.headers);
        self.request_kind = request_body_kind(&self.method, &self.request_headers);
        let rest = self.request_raw.split_off(len);
        self.request_raw.clear();
        self.request_pending.splice(0..0, rest);
        true
    }

    fn consume_request_body(&mut self) -> Step {
        match self.request_kind {
            BodyKind::None => {
                self.phase = Phase::Response;
                Step::Continue
            }
            BodyKind::Fixed(0) => {
                self.phase = Phase::Response;
                Step::Continue
            }
            BodyKind::Fixed(left) => {
                if self.request_pending.is_empty() {
                    return Step::NeedMore;
                }
                let take = left.min(self.request_pending.len());
                let chunk: Vec<u8> = self.request_pending.drain(..take).collect();
                append_capped(
                    &mut self.request_body,
                    &chunk,
                    self.body_cap,
                    &mut self.request_truncated,
                );
                let left = left - take;
                self.request_kind = BodyKind::Fixed(left);
                if left == 0 {
                    self.phase = Phase::Response;
                }
                Step::Continue
            }
            BodyKind::Chunked => {
                if self.request_pending.is_empty() {
                    return Step::NeedMore;
                }
                let data: Vec<u8> = self.request_pending.drain(..).collect();
                let done = self.request_chunks.push(
                    &data,
                    &mut self.request_body,
                    self.body_cap,
                    &mut self.request_truncated,
                );
                if done {
                    self.phase = Phase::Response;
                }
                Step::Continue
            }
            BodyKind::Close => {
                if !self.request_pending.is_empty() {
                    let data: Vec<u8> = self.request_pending.drain(..).collect();
                    append_capped(
                        &mut self.request_body,
                        &data,
                        self.body_cap,
                        &mut self.request_truncated,
                    );
                    return Step::Continue;
                }
                if !self.response_pending.is_empty() || !self.response_raw.is_empty() {
                    self.phase = Phase::Response;
                    return Step::Continue;
                }
                Step::NeedMore
            }
        }
    }

    fn pull_response(&mut self) -> Step {
        if self.response_headers.is_empty() && self.status.is_none() {
            if self.response_pending.is_empty() && self.response_raw.is_empty() {
                return Step::NeedMore;
            }
            self.response_raw.append(&mut self.response_pending);
            if header_end(&self.response_raw).is_none() {
                if self.response_raw.len() > HEADER_CAP {
                    self.phase = Phase::Sink;
                }
                return Step::NeedMore;
            }
            return if self.parse_response() {
                Step::Continue
            } else {
                self.phase = Phase::Sink;
                Step::NeedMore
            };
        }
        self.consume_response_body()
    }

    fn parse_response(&mut self) -> bool {
        let mut storage = [httparse::EMPTY_HEADER; 64];
        let mut parsed = httparse::Response::new(&mut storage);
        let len = match parsed.parse(&self.response_raw) {
            Ok(httparse::Status::Complete(len)) => len,
            _ => return false,
        };
        let status = parsed.code.unwrap_or(0);
        if status == 0 {
            return false;
        }
        self.status = Some(status);
        self.response_headers = header_pairs(parsed.headers);
        self.websocket = status == 101;
        self.response_kind =
            response_body_kind(&self.method, status, &self.response_headers, self.websocket);
        let rest = self.response_raw.split_off(len);
        self.response_raw.clear();
        if self.websocket {
            self.response_pending.clear();
        } else {
            self.response_pending.splice(0..0, rest);
        }
        true
    }

    fn consume_response_body(&mut self) -> Step {
        match self.response_kind {
            BodyKind::None => Step::Emit,
            BodyKind::Fixed(0) => Step::Emit,
            BodyKind::Fixed(left) => {
                if self.response_pending.is_empty() {
                    return Step::NeedMore;
                }
                let take = left.min(self.response_pending.len());
                let chunk: Vec<u8> = self.response_pending.drain(..take).collect();
                append_capped(
                    &mut self.response_body,
                    &chunk,
                    self.body_cap,
                    &mut self.response_truncated,
                );
                let left = left - take;
                self.response_kind = BodyKind::Fixed(left);
                if left == 0 {
                    Step::Emit
                } else {
                    Step::Continue
                }
            }
            BodyKind::Chunked => {
                if self.response_pending.is_empty() {
                    return Step::NeedMore;
                }
                let data: Vec<u8> = self.response_pending.drain(..).collect();
                let done = self.response_chunks.push(
                    &data,
                    &mut self.response_body,
                    self.body_cap,
                    &mut self.response_truncated,
                );
                if done {
                    Step::Emit
                } else {
                    Step::Continue
                }
            }
            BodyKind::Close => {
                if self.response_pending.is_empty() {
                    return Step::NeedMore;
                }
                let data: Vec<u8> = self.response_pending.drain(..).collect();
                append_capped(
                    &mut self.response_body,
                    &data,
                    self.body_cap,
                    &mut self.response_truncated,
                );
                Step::Continue
            }
        }
    }

    fn take(&mut self) -> Exchange {
        let duration_ms = self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let exchange = Exchange {
            id: 0,
            started_unix_ms: self.started_unix_ms,
            duration_ms,
            method: std::mem::take(&mut self.method),
            path: std::mem::take(&mut self.path),
            status: self.status.take(),
            websocket: self.websocket,
            request_headers: std::mem::take(&mut self.request_headers),
            response_headers: std::mem::take(&mut self.response_headers),
            request_body: String::from_utf8_lossy(&self.request_body).into_owned(),
            response_body: String::from_utf8_lossy(&self.response_body).into_owned(),
            request_truncated: self.request_truncated,
            response_truncated: self.response_truncated,
        };
        self.websocket = false;
        self.request_body.clear();
        self.response_body.clear();
        self.request_truncated = false;
        self.response_truncated = false;
        self.request_raw.clear();
        self.response_raw.clear();
        self.request_kind = BodyKind::None;
        self.response_kind = BodyKind::None;
        self.request_chunks = ChunkDecode::default();
        self.response_chunks = ChunkDecode::default();
        self.phase = Phase::Request;
        exchange
    }
}

#[derive(Default)]
struct ChunkDecode {
    pending: Vec<u8>,
    done: bool,
}

impl ChunkDecode {
    fn push(&mut self, data: &[u8], out: &mut Vec<u8>, cap: usize, truncated: &mut bool) -> bool {
        if self.done {
            return true;
        }
        self.pending.extend_from_slice(data);
        if self.pending.len() > cap + HEADER_CAP {
            *truncated = true;
            self.done = true;
            self.pending.clear();
            return true;
        }
        loop {
            let Some(line_at) = find_crlf(&self.pending) else {
                return false;
            };
            let line = &self.pending[..line_at];
            let size_bytes = line.split(|&byte| byte == b';').next().unwrap_or(line);
            let Ok(text) = std::str::from_utf8(size_bytes) else {
                *truncated = true;
                self.done = true;
                return true;
            };
            let Ok(size) = usize::from_str_radix(text.trim(), 16) else {
                *truncated = true;
                self.done = true;
                return true;
            };
            if size == 0 {
                let Some(end) = header_end(&self.pending) else {
                    return false;
                };
                self.pending.drain(..end);
                self.done = true;
                return true;
            }
            let start = line_at + 2;
            let end = start + size;
            if self.pending.len() < end + 2 {
                return false;
            }
            if &self.pending[end..end + 2] != b"\r\n" {
                *truncated = true;
                self.done = true;
                return true;
            }
            append_capped(out, &self.pending[start..end], cap, truncated);
            self.pending.drain(..end + 2);
        }
    }
}

fn request_body_kind(method: &str, headers: &[HeaderPair]) -> BodyKind {
    if headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("transfer-encoding") && chunked(&header.value)
    }) {
        return BodyKind::Chunked;
    }
    if let Some(length) = content_length(headers) {
        return BodyKind::Fixed(length);
    }
    match method {
        "POST" | "PUT" | "PATCH" => BodyKind::Close,
        _ => BodyKind::None,
    }
}

fn response_body_kind(
    method: &str,
    status: u16,
    headers: &[HeaderPair],
    websocket: bool,
) -> BodyKind {
    if websocket
        || method.eq_ignore_ascii_case("HEAD")
        || status == 204
        || status == 304
        || (100..200).contains(&status)
    {
        return BodyKind::None;
    }
    if headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("transfer-encoding") && chunked(&header.value)
    }) {
        return BodyKind::Chunked;
    }
    if let Some(length) = content_length(headers) {
        return BodyKind::Fixed(length);
    }
    BodyKind::Close
}

fn chunked(value: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
}

fn content_length(headers: &[HeaderPair]) -> Option<usize> {
    headers.iter().find_map(|header| {
        if header.name.eq_ignore_ascii_case("content-length") {
            header.value.trim().parse().ok()
        } else {
            None
        }
    })
}

fn header_pairs(headers: &[httparse::Header<'_>]) -> Vec<HeaderPair> {
    headers
        .iter()
        .map(|header| HeaderPair {
            name: header.name.to_string(),
            value: String::from_utf8_lossy(header.value).into_owned(),
        })
        .collect()
}

fn append_capped(body: &mut Vec<u8>, chunk: &[u8], cap: usize, truncated: &mut bool) {
    if body.len() >= cap {
        *truncated = true;
        return;
    }
    let room = cap - body.len();
    if chunk.len() > room {
        body.extend_from_slice(&chunk[..room]);
        *truncated = true;
    } else {
        body.extend_from_slice(chunk);
    }
}

fn header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|window| window == b"\r\n")
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

async fn handle_browser(mut socket: TcpStream, store: Store) -> anyhow::Result<()> {
    let head = read_head(&mut socket).await?;
    let path = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let (status, content_type, body) = if path == "/" {
        (200, "text/html; charset=utf-8", PAGE.as_bytes().to_vec())
    } else if path == "/api/requests" {
        let body = serde_json::to_vec(&store.list()).unwrap_or_else(|_| b"[]".to_vec());
        (200, "application/json", body)
    } else {
        (404, "text/plain; charset=utf-8", b"not found\n".to_vec())
    };
    let header = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reason(status),
        body.len()
    );
    socket.write_all(header.as_bytes()).await?;
    socket.write_all(&body).await?;
    let _ = socket.shutdown().await;
    Ok(())
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        _ => "Not Found",
    }
}

async fn read_head(socket: &mut TcpStream) -> anyhow::Result<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while header_end(&buf).is_none() && buf.len() < 8192 {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        let n = match tokio::time::timeout(left, socket.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => n,
            Ok(Err(_)) => break,
        };
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(session: &mut Session, request: &[u8], response: &[u8]) -> Vec<Exchange> {
        let mut found = session.push_visitor(request);
        found.extend(session.push_local(response));
        found.extend(session.finish());
        found
    }

    #[test]
    fn captures_a_post_and_its_response() {
        let mut session = Session::new(BODY_CAP);
        let body = "visitor-body-9c2e";
        let request = format!(
            "POST /checked HTTP/1.1\r\nHost: app.test\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let response =
            b"HTTP/1.1 201 Created\r\nContent-Length: 11\r\nConnection: close\r\n\r\nupstream-ok";
        let found = feed(&mut session, request.as_bytes(), response);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].method, "POST");
        assert_eq!(found[0].path, "/checked");
        assert_eq!(found[0].status, Some(201));
        assert_eq!(found[0].request_body, "visitor-body-9c2e");
        assert_eq!(found[0].response_body, "upstream-ok");
        assert!(!found[0].request_truncated);
    }

    #[test]
    fn cuts_a_body_at_the_cap_and_still_keeps_the_rest_of_the_message() {
        let mut session = Session::new(4);
        let request = b"POST /x HTTP/1.1\r\nContent-Length: 8\r\n\r\nabcdefgh";
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n12345678";
        let found = feed(&mut session, request, response);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].request_body, "abcd");
        assert!(found[0].request_truncated);
        assert_eq!(found[0].response_body, "1234");
        assert!(found[0].response_truncated);
    }

    #[test]
    fn decodes_a_chunked_response() {
        let mut session = Session::new(BODY_CAP);
        let request = b"GET /x HTTP/1.1\r\nHost: app.test\r\n\r\n";
        let response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let found = feed(&mut session, request, response);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].response_body, "hello");
        assert_eq!(found[0].status, Some(200));
    }

    #[test]
    fn a_websocket_upgrade_does_not_keep_the_frames() {
        let mut session = Session::new(BODY_CAP);
        let request = b"GET /ws HTTP/1.1\r\nHost: app.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        let response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\necho-ok";
        let found = feed(&mut session, request, response);
        assert_eq!(found.len(), 1);
        assert!(found[0].websocket);
        assert!(found[0].response_body.is_empty());
        assert!(session.push_local(b"more-frames").is_empty());
    }

    #[tokio::test]
    async fn inspector_refuses_a_public_address() {
        match Inspector::bind("0.0.0.0:0".parse().unwrap()).await {
            Err(err) => assert!(err.to_string().contains("loopback"), "{err}"),
            Ok(_) => panic!("inspector accepted a public address"),
        }
    }
}
