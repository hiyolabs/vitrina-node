//! Клиент локального узла `vitrina-node`: сопряжение по коду/метке, переподключаемый WSS и HTTPS.
//!
//! TLS с самоподписанным сертификатом узла: при первом сопряжении запоминается его
//! SHA-256 отпечаток, каждое следующее подключение требует точного совпадения.

use crate::proto::{
    ClientRole, GuestBoardSnapshot, MAX_WS_FRAME, ManifestKind, WsFromNode, WsToNode,
};
use crate::{DEFAULT_PORT, WS_PATH, headers};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tungstenite::{Message, WebSocket, protocol::WebSocketConfig};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    Unreachable,
    Refused(String),
    WrongNode,
    Protocol,
    Http { status: u16, body: String },
}

impl ClientError {
    pub fn message(&self) -> String {
        match self {
            Self::Unreachable => "Узел не отвечает. Проверьте адрес и локальную сеть.".into(),
            Self::Refused(m) => m.clone(),
            Self::WrongNode => "По этому адресу отвечает другой узел: отпечаток сертификата не совпадает с запомненным.".into(),
            Self::Protocol => "Узел ответил непонятно — возможно, несовместимая версия.".into(),
            Self::Http { status, body } => format!("HTTP {status}: {body}"),
        }
    }
}

/// `host` или `host:port` (IPv4, доменное имя или `[v6]:port`); без порта ставится `DEFAULT_PORT`.
pub fn normalize(address: &str) -> Option<String> {
    let a = address.trim();
    if a.is_empty()
        || a.len() > 255
        || !a.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
    {
        return None;
    }
    let has_port = if a.starts_with('[') { a.contains("]:") } else { a.matches(':').count() == 1 };
    Some(if has_port { a.to_owned() } else { format!("{a}:{DEFAULT_PORT}") })
}

type TlsStream = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;
type WsSocket = WebSocket<TlsStream>;

const POLL: Duration = Duration::from_millis(50);

#[derive(Debug)]
struct Pin {
    expected: Option<String>,
    seen: Mutex<Option<String>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp = crate::fingerprint(end_entity.as_ref());
        *self.seen.lock().unwrap() = Some(fp.clone());
        match &self.expected {
            Some(pinned) if *pinned != fp => {
                Err(rustls::Error::General("node certificate does not match pinned fingerprint".into()))
            }
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn connect_tls(address: &str, pin: Option<&str>) -> Result<(String, TlsStream, String), ClientError> {
    let addr = normalize(address).ok_or(ClientError::Unreachable)?;
    let mut targets: Vec<_> = addr.to_socket_addrs().map_err(|_| ClientError::Unreachable)?.collect();
    targets.sort_by_key(|t| t.is_ipv6());
    let tcp = targets
        .iter()
        .find_map(|t| TcpStream::connect_timeout(t, Duration::from_secs(2)).ok())
        .ok_or(ClientError::Unreachable)?;
    let _ = tcp.set_nodelay(true);
    tcp.set_read_timeout(Some(Duration::from_secs(10))).map_err(|_| ClientError::Unreachable)?;
    tcp.set_write_timeout(Some(Duration::from_secs(10))).map_err(|_| ClientError::Unreachable)?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(Pin {
        expected: pin.map(str::to_owned),
        seen: Mutex::new(None),
        provider: provider.clone(),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| ClientError::Protocol)?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(crate::CERT_NAME).map_err(|_| ClientError::Protocol)?;
    let conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|_| ClientError::Protocol)?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    while tls.conn.is_handshaking() {
        if tls.conn.complete_io(&mut tls.sock).is_err() {
            let seen = verifier.seen.lock().unwrap().clone();
            return Err(match (pin, seen) {
                (Some(p), Some(s)) if p != s => ClientError::WrongNode,
                _ => ClientError::Unreachable,
            });
        }
    }
    let seen = verifier.seen.lock().unwrap().clone().ok_or(ClientError::Protocol)?;
    Ok((addr, tls, seen))
}

fn connect_ws(address: &str, pin: Option<&str>) -> Result<(WsSocket, String), ClientError> {
    let (addr, tls, seen) = connect_tls(address, pin)?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_FRAME))
        .max_frame_size(Some(MAX_WS_FRAME));
    let (ws, _) = tungstenite::client::client_with_config(format!("wss://{addr}{WS_PATH}"), tls, Some(config))
        .map_err(|_| ClientError::Unreachable)?;
    Ok((ws, seen))
}

fn next_ws(ws: &mut WsSocket, limit: Duration) -> Result<WsFromNode, ClientError> {
    let start = Instant::now();
    loop {
        match ws.read() {
            Ok(Message::Text(t)) => return WsFromNode::decode(&t).ok_or(ClientError::Protocol),
            Ok(Message::Close(_)) => return Err(ClientError::Unreachable),
            Ok(_) => {}
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => return Err(ClientError::Unreachable),
        }
        if start.elapsed() > limit {
            return Err(ClientError::Unreachable);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paired {
    pub token: String,
    pub role: ClientRole,
    pub fingerprint: String,
}

pub fn pair(
    address: &str,
    code: &str,
    device: &str,
    name: &str,
    role: ClientRole,
    expected: Option<&str>,
) -> Result<Paired, ClientError> {
    finish_pair(
        address,
        expected,
        WsToNode::Pair {
            code: code.trim().into(),
            device: device.into(),
            name: name.into(),
            role,
        },
        5,
    )
}

pub fn request_pair(
    address: &str,
    device: &str,
    name: &str,
    role: ClientRole,
    tag: &str,
    expected: &str,
) -> Result<Paired, ClientError> {
    finish_pair(
        address,
        Some(expected),
        WsToNode::RequestPair {
            device: device.into(),
            name: name.into(),
            role,
            tag: tag.into(),
        },
        65,
    )
}

fn finish_pair(
    address: &str,
    expected: Option<&str>,
    message: WsToNode,
    seconds: u64,
) -> Result<Paired, ClientError> {
    let (mut ws, fingerprint) = connect_ws(address, expected)?;
    ws.send(Message::Text(message.encode().into()))
        .map_err(|_| ClientError::Unreachable)?;
    let reply = next_ws(&mut ws, Duration::from_secs(seconds));
    let _ = ws.close(None);
    match reply? {
        WsFromNode::Paired { token, role } => Ok(Paired { token, role, fingerprint }),
        WsFromNode::Refused { message } => Err(ClientError::Refused(message)),
        _ => Err(ClientError::Protocol),
    }
}

pub trait WsSink: Send + Sync {
    fn connected(&self, on: bool, revision: u64, node_name: &str, bufet_connected: bool);
    fn manifest_changed(&self, kind: ManifestKind, id: &str, revision: u64, deleted: bool);
    fn status_changed(&self, screen_id: &str, revision: u64);
    fn order_board_changed(&self, snapshot: GuestBoardSnapshot);
    fn refused(&self, message: &str);
}

pub struct WsLink {
    stop: Arc<AtomicBool>,
}

impl WsLink {
    pub fn start(
        address: &str,
        device: &str,
        token: &str,
        fingerprint: &str,
        subscribe_points: Vec<i64>,
        sink: Arc<dyn WsSink>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let address = address.to_owned();
        let pin = fingerprint.to_owned();
        let hello = WsToNode::Hello {
            device: device.to_owned(),
            token: token.to_owned(),
            subscribe_points,
        };
        let flag = stop.clone();
        let _ = std::thread::Builder::new()
            .name("vitrina-ws-link".into())
            .spawn(move || run_ws(&address, &pin, &hello, &*sink, &flag));
        Self { stop }
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for WsLink {
    fn drop(&mut self) {
        self.stop();
    }
}

enum WsEnd {
    Stopped,
    Refused,
    Broken,
}

fn run_ws(address: &str, pin: &str, hello: &WsToNode, sink: &dyn WsSink, stop: &AtomicBool) {
    let mut pause = 1u64;
    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        match ws_session(address, pin, hello, sink, stop) {
            WsEnd::Stopped | WsEnd::Refused => return,
            WsEnd::Broken => {}
        }
        if started.elapsed().as_secs() > 30 {
            pause = 1;
        }
        for _ in 0..pause * 10 {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        pause = (pause * 2).min(30);
    }
}

fn ws_session(address: &str, pin: &str, hello: &WsToNode, sink: &dyn WsSink, stop: &AtomicBool) -> WsEnd {
    let mut ws = match connect_ws(address, Some(pin)) {
        Ok((ws, _)) => ws,
        Err(e @ ClientError::WrongNode) => {
            sink.refused(&e.message());
            return WsEnd::Refused;
        }
        Err(_) => return WsEnd::Broken,
    };
    if ws.send(Message::Text(hello.encode().into())).is_err() {
        return WsEnd::Broken;
    }
    match next_ws(&mut ws, Duration::from_secs(5)) {
        Ok(WsFromNode::Welcome { revision, node_name, bufet_connected }) => {
            sink.connected(true, revision, &node_name, bufet_connected);
        }
        Ok(WsFromNode::Refused { message }) => {
            sink.refused(&message);
            return WsEnd::Refused;
        }
        _ => return WsEnd::Broken,
    }
    let _ = ws.get_ref().sock.set_read_timeout(Some(POLL));
    let (mut last_in, mut last_out) = (Instant::now(), Instant::now());
    let end = loop {
        if stop.load(Ordering::Relaxed) {
            break WsEnd::Stopped;
        }
        match ws.read() {
            Ok(Message::Text(t)) => {
                last_in = Instant::now();
                match WsFromNode::decode(&t) {
                    Some(WsFromNode::ManifestChanged { kind, id, revision, deleted }) => {
                        sink.manifest_changed(kind, &id, revision, deleted);
                    }
                    Some(WsFromNode::StatusChanged { screen_id, revision }) => {
                        sink.status_changed(&screen_id, revision);
                    }
                    Some(WsFromNode::OrderBoardChanged { snapshot }) => {
                        sink.order_board_changed(snapshot);
                    }
                    Some(WsFromNode::Refused { message }) => {
                        sink.refused(&message);
                        break WsEnd::Refused;
                    }
                    _ => {}
                }
            }
            Ok(Message::Close(_)) => break WsEnd::Broken,
            Ok(_) => last_in = Instant::now(),
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => break WsEnd::Broken,
        }
        if last_out.elapsed().as_secs() >= crate::PING_INTERVAL_SECONDS as u64 {
            if ws.send(Message::Text(WsToNode::Ping.encode().into())).is_err() {
                break WsEnd::Broken;
            }
            last_out = Instant::now();
        }
        if last_in.elapsed().as_secs() > crate::SILENCE_TIMEOUT_SECONDS as u64 {
            break WsEnd::Broken;
        }
    };
    let _ = ws.close(None);
    sink.connected(false, 0, "", false);
    end
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaResponse {
    pub status: u16,
    pub etag: Option<String>,
    pub content_range: Option<String>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// Синхронный HTTPS-клиент с пиннингом сертификата узла (используется в CLI и тестах).
#[derive(Debug, Clone)]
pub struct HttpClient {
    address: String,
    device: String,
    token: String,
    fingerprint: String,
}

impl HttpClient {
    pub fn new(address: &str, device: &str, token: &str, fingerprint: &str) -> Self {
        Self {
            address: address.to_owned(),
            device: device.to_owned(),
            token: token.to_owned(),
            fingerprint: fingerprint.to_owned(),
        }
    }

    pub fn health(&self) -> Result<Value, ClientError> {
        let resp = self.request("GET", "/api/v1/health", &[], &[])?;
        serde_json::from_slice(&resp.body).map_err(|_| ClientError::Protocol)
    }

    pub fn snapshot(&self) -> Result<(Value, String), ClientError> {
        let resp = self.request("GET", "/api/v1/snapshot", &[], &[])?;
        let etag = resp.headers.get("etag").cloned().unwrap_or_default();
        let value = serde_json::from_slice(&resp.body).map_err(|_| ClientError::Protocol)?;
        Ok((value, etag))
    }

    pub fn put_manifest(
        &self,
        kind: ManifestKind,
        id: &str,
        body: &Value,
        if_match: Option<&str>,
    ) -> Result<(Value, String), ClientError> {
        let path = format!("/api/v1/manifest/{}/{}", kind.as_str(), id);
        let bytes = serde_json::to_vec(body).map_err(|_| ClientError::Protocol)?;
        let mut extra = vec![("Content-Type", "application/json")];
        if let Some(tag) = if_match {
            extra.push((headers::IF_MATCH, tag));
        }
        let resp = self.request("PUT", &path, &extra, &bytes)?;
        let etag = resp.headers.get("etag").cloned().unwrap_or_default();
        let value = serde_json::from_slice(&resp.body).map_err(|_| ClientError::Protocol)?;
        Ok((value, etag))
    }

    pub fn delete_manifest(&self, kind: ManifestKind, id: &str) -> Result<(), ClientError> {
        let path = format!("/api/v1/manifest/{}/{}", kind.as_str(), id);
        let _ = self.request("DELETE", &path, &[], &[])?;
        Ok(())
    }

    pub fn put_media(
        &self,
        id: &str,
        ext: &str,
        bytes: &[u8],
        sha256: Option<&str>,
    ) -> Result<String, ClientError> {
        let path = format!("/api/v1/media/{id}");
        let mut extra = vec![(headers::FILE_EXTENSION, ext)];
        if let Some(hash) = sha256 {
            extra.push((headers::CONTENT_SHA256, hash));
        }
        let resp = self.request("PUT", &path, &extra, bytes)?;
        Ok(resp.headers.get("etag").cloned().unwrap_or_default())
    }

    pub fn get_media(&self, id: &str, range: Option<&str>) -> Result<MediaResponse, ClientError> {
        let path = format!("/api/v1/media/{id}");
        let mut extra = Vec::new();
        if let Some(r) = range {
            extra.push(("Range", r));
        }
        let resp = self.request_raw("GET", &path, &extra, &[])?;
        if resp.status != 200 && resp.status != 206 {
            return Err(ClientError::Http {
                status: resp.status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            });
        }
        Ok(MediaResponse {
            status: resp.status,
            etag: resp.headers.get("etag").cloned(),
            content_range: resp.headers.get("content-range").cloned(),
            content_type: resp.headers.get("content-type").cloned(),
            body: resp.body,
        })
    }

    pub fn delete_media(&self, id: &str) -> Result<(), ClientError> {
        let path = format!("/api/v1/media/{id}");
        let _ = self.request("DELETE", &path, &[], &[])?;
        Ok(())
    }

    pub fn get_order_board(&self, point_id: i64) -> Result<GuestBoardSnapshot, ClientError> {
        let path = format!("/api/v1/order-board/{point_id}");
        let resp = self.request("GET", &path, &[], &[])?;
        serde_json::from_slice(&resp.body).map_err(|_| ClientError::Protocol)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Result<RawHttpResponse, ClientError> {
        let resp = self.request_raw(method, path, extra, body)?;
        if !(200..300).contains(&resp.status) {
            return Err(ClientError::Http {
                status: resp.status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            });
        }
        Ok(resp)
    }

    fn request_raw(
        &self,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Result<RawHttpResponse, ClientError> {
        let (addr, mut tls, _) = connect_tls(&self.address, Some(&self.fingerprint))?;
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\n{}: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.token,
            headers::DEVICE_ID,
            self.device,
            body.len(),
        );
        for (k, v) in extra {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        tls.write_all(head.as_bytes()).map_err(|_| ClientError::Unreachable)?;
        if !body.is_empty() {
            tls.write_all(body).map_err(|_| ClientError::Unreachable)?;
        }
        tls.flush().map_err(|_| ClientError::Unreachable)?;
        read_http_response(tls)
    }
}

struct RawHttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_http_response(stream: TlsStream) -> Result<RawHttpResponse, ClientError> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    if reader.read_line(&mut status_line).map_err(|_| ClientError::Unreachable)? == 0 {
        return Err(ClientError::Unreachable);
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(ClientError::Protocol)?;
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).map_err(|_| ClientError::Unreachable)? == 0 {
            return Err(ClientError::Protocol);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        read_chunked(&mut reader)?
    } else if let Some(len) = headers.get("content-length").and_then(|v| v.parse::<usize>().ok()) {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(|_| ClientError::Unreachable)?;
        buf
    } else {
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).map_err(|_| ClientError::Unreachable)?;
        buf
    };
    Ok(RawHttpResponse { status, headers, body })
}

fn read_chunked<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, ClientError> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader.read_line(&mut size_line).map_err(|_| ClientError::Unreachable)? == 0 {
            return Err(ClientError::Protocol);
        }
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex, 16).map_err(|_| ClientError::Protocol)?;
        if len == 0 {
            let mut tail = String::new();
            let _ = reader.read_line(&mut tail);
            break;
        }
        let mut chunk = vec![0u8; len];
        reader.read_exact(&mut chunk).map_err(|_| ClientError::Unreachable)?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|_| ClientError::Unreachable)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(normalize("192.168.1.20").as_deref(), Some("192.168.1.20:47820"));
        assert_eq!(normalize(" node.local:9000 ").as_deref(), Some("node.local:9000"));
        assert_eq!(normalize("[fe80::1]").as_deref(), Some("[fe80::1]:47820"));
        assert_eq!(normalize("[fe80::1]:9000").as_deref(), Some("[fe80::1]:9000"));
        for bad in ["", "http://x", "a b", "x/y"] {
            assert_eq!(normalize(bad), None, "{bad}");
        }
    }
}
