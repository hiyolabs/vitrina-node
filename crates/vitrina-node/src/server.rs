//! Сервер локального узла `vitrina-node`: сопряжение, роли, WSS push и HTTPS API на одном TLS-порту.

use crate::config::NodeConfig;
use crate::http::{
    BodyReader, HttpHead, PrefixedStream, ReadBodyError, ReadHeadError, parse_byte_range,
    read_http_head, write_json, write_response,
};
use crate::order_board::{NullOrderBoardSource, OrderBoardSource};
use crate::store::{
    MAX_MEDIA_BYTES, MediaPutError, Paired, Store, incoming_wins_conflict, record_key,
    referenced_asset_ids,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use tungstenite::{Message, protocol::WebSocketConfig};
use vitrina_link::headers;
use vitrina_link::proto::{
    ClientRole, GuestBoardSnapshot, MAX_WS_FRAME, ManifestKind, WsFromNode, WsToNode,
};

const MAX_PEERS: usize = 64;
const MAX_FAILURES: u32 = 5;
const POLL: Duration = Duration::from_millis(50);

pub type Approval = Box<dyn Fn(&str, ClientRole, &str) -> Result<(), String> + Send + Sync>;

struct WsPeer {
    subscribe_points: Vec<i64>,
    tx: mpsc::Sender<String>,
}

struct Pairing {
    code: String,
    failures: u32,
}

#[derive(Default)]
struct WsConn {
    peer: Option<u64>,
    rx: Option<mpsc::Receiver<String>>,
    close: bool,
}

pub struct Node {
    config: NodeConfig,
    fingerprint: String,
    approve: Option<Approval>,
    store: Box<dyn Store>,
    order_board: Arc<dyn OrderBoardSource>,
    paired: Mutex<Vec<Paired>>,
    pairing: Mutex<Pairing>,
    manifest: Mutex<BTreeMap<(ManifestKind, String), (u64, Value)>>,
    peers: Mutex<HashMap<u64, WsPeer>>,
    next_peer: AtomicU64,
    revision: AtomicU64,
    on_code: Box<dyn Fn(&str) + Send + Sync>,
}

fn random_bytes<const N: usize>() -> [u8; N] {
    use ring::rand::SecureRandom;
    let mut b = [0u8; N];
    ring::rand::SystemRandom::new().fill(&mut b).expect("system random");
    b
}

fn token_hash(token: &str) -> String {
    vitrina_link::sha256_hex(token.as_bytes())
}

fn new_code() -> String {
    format!("{:06}", u32::from_le_bytes(random_bytes::<4>()) % 1_000_000)
}

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn format_etag(rev: u64) -> String {
    format!("\"rev-{rev}\"")
}

fn parse_etag_match(header: &str) -> Option<u64> {
    let trimmed = header.trim().trim_matches('"');
    let num = trimmed.strip_prefix("rev-").unwrap_or(trimmed);
    num.parse::<u64>().ok()
}

fn media_content_type(ext: &str) -> &'static str {
    match ext {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "heic" => "image/heic",
        "webp" => "image/webp",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        _ => "application/octet-stream",
    }
}

impl Node {
    pub fn new(
        store: Box<dyn Store>,
        config: NodeConfig,
        fingerprint: String,
        order_board: Arc<dyn OrderBoardSource>,
        on_code: Box<dyn Fn(&str) + Send + Sync>,
        approve: Option<Approval>,
    ) -> Arc<Self> {
        let manifest = store.load_manifest().unwrap_or_default();
        let max_rev = manifest.values().map(|(r, _)| *r).max().unwrap_or(0);
        let code = new_code();
        on_code(&code);
        Arc::new(Self {
            config,
            fingerprint,
            approve,
            paired: Mutex::new(store.load_paired()),
            store,
            order_board,
            pairing: Mutex::new(Pairing { code, failures: 0 }),
            manifest: Mutex::new(manifest),
            peers: Mutex::new(HashMap::new()),
            next_peer: AtomicU64::new(1),
            revision: AtomicU64::new(max_rev),
            on_code,
        })
    }

    pub fn with_null_board(
        store: Box<dyn Store>,
        config: NodeConfig,
        fingerprint: String,
        on_code: Box<dyn Fn(&str) + Send + Sync>,
        approve: Option<Approval>,
    ) -> Arc<Self> {
        Self::new(
            store,
            config,
            fingerprint,
            Arc::new(NullOrderBoardSource),
            on_code,
            approve,
        )
    }

    pub fn pair_code(&self) -> String {
        self.pairing.lock().unwrap().code.clone()
    }

    pub fn online_ws_peers(&self) -> usize {
        self.peers.lock().unwrap().len()
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn config(&self) -> &NodeConfig {
        &self.config
    }

    /// Публикует обновление табло заказов Bufet One всем подписанным ТВ-клиентам.
    pub fn publish_order_board(&self, snapshot: GuestBoardSnapshot) {
        let point_id = snapshot.point_id;
        let frame = WsFromNode::OrderBoardChanged { snapshot }.encode();
        self.broadcast(|peer| {
            peer.subscribe_points.is_empty() || peer.subscribe_points.contains(&point_id)
        }, &frame);
    }

    /// Запускает сборку мусора неиспользуемых медиафайлов.
    pub fn collect_media_garbage(&self, grace: Duration) -> io::Result<usize> {
        let keep = {
            let manifest = self.manifest.lock().unwrap();
            referenced_asset_ids(&manifest)
        };
        self.store.collect_media_garbage(&keep, grace)
    }

    pub fn serve(self: &Arc<Self>, listener: TcpListener, tls: Arc<rustls::ServerConfig>) {
        let never_stop = Arc::new(AtomicBool::new(false));
        self.serve_until(listener, tls, never_stop);
    }

    pub fn serve_until(
        self: &Arc<Self>,
        listener: TcpListener,
        tls: Arc<rustls::ServerConfig>,
        stop: Arc<AtomicBool>,
    ) {
        let _ = listener.set_nonblocking(true);
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if self.online_ws_peers() >= MAX_PEERS {
                        continue;
                    }
                    let (node, tls, stop_flag) = (self.clone(), tls.clone(), stop.clone());
                    let _ = std::thread::Builder::new()
                        .name("vitrina-node-conn".into())
                        .spawn(move || node.connection(stream, tls, stop_flag));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    }

    fn connection(
        self: &Arc<Self>,
        stream: TcpStream,
        tls: Arc<rustls::ServerConfig>,
        stop: Arc<AtomicBool>,
    ) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let Ok(conn) = rustls::ServerConnection::new(tls) else {
            return;
        };
        let mut tls_stream = rustls::StreamOwned::new(conn, stream);
        while tls_stream.conn.is_handshaking() {
            if tls_stream.conn.complete_io(&mut tls_stream.sock).is_err() {
                return;
            }
        }
        let mut prefixed = PrefixedStream::new(tls_stream);

        loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let head = match read_http_head(&mut prefixed) {
                Ok(h) => h,
                Err(ReadHeadError::Eof) => return,
                Err(ReadHeadError::TooLarge) => {
                    let _ = write_json(&mut prefixed, 413, &[], &json!({"error": "Заголовок слишком большой."}), true);
                    return;
                }
                Err(ReadHeadError::BadRequest) => {
                    let _ = write_json(&mut prefixed, 400, &[], &json!({"error": "Некорректный HTTP-запрос."}), true);
                    return;
                }
                Err(ReadHeadError::Io(_)) => return,
            };

            if head.is_websocket_upgrade() && head.path == vitrina_link::WS_PATH {
                prefixed.push_front(&head.raw_head);
                self.serve_websocket(prefixed, stop);
                return;
            }

            let close = head.wants_close();
            self.handle_http(&head, &mut prefixed, close);
            if close {
                return;
            }
        }
    }

    fn serve_websocket(
        self: &Arc<Self>,
        stream: PrefixedStream<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>,
        stop: Arc<AtomicBool>,
    ) {
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_WS_FRAME))
            .max_frame_size(Some(MAX_WS_FRAME));
        let Ok(mut ws) = tungstenite::accept_with_config(stream, Some(config)) else {
            return;
        };
        let _ = ws.get_ref().inner.sock.set_read_timeout(Some(POLL));
        let mut conn = WsConn::default();
        let mut last_in = Instant::now();
        let silence = Duration::from_secs(vitrina_link::SILENCE_TIMEOUT_SECONDS as u64);

        'run: loop {
            if stop.load(Ordering::Relaxed) {
                let _ = ws.close(None);
                break;
            }
            match ws.read() {
                Ok(Message::Text(t)) => {
                    last_in = Instant::now();
                    for reply in self.on_ws_message(&t, &mut conn) {
                        if ws.send(Message::Text(reply.into())).is_err() {
                            break 'run;
                        }
                    }
                    if conn.close {
                        let _ = ws.close(None);
                        let _ = ws.flush();
                        break;
                    }
                }
                Ok(Message::Close(_)) => break,
                Ok(_) => last_in = Instant::now(),
                Err(tungstenite::Error::Io(e))
                    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
                Err(_) => break,
            }
            if let Some(rx) = &conn.rx {
                while let Ok(m) = rx.try_recv() {
                    if ws.send(Message::Text(m.into())).is_err() {
                        break 'run;
                    }
                }
            }
            if last_in.elapsed() > silence {
                break;
            }
        }
        if let Some(id) = conn.peer {
            self.peers.lock().unwrap().remove(&id);
        }
    }

    fn rotate(&self, p: &mut Pairing) {
        p.code = new_code();
        p.failures = 0;
        (self.on_code)(&p.code);
    }

    fn refuse_ws(conn: &mut WsConn, message: &str) -> Vec<String> {
        conn.close = true;
        vec![WsFromNode::Refused { message: message.into() }.encode()]
    }

    fn register_device(
        &self,
        conn: &mut WsConn,
        device: String,
        name: String,
        role: ClientRole,
    ) -> Result<Vec<String>, &'static str> {
        let token = vitrina_link::hex_lower(&random_bytes::<32>());
        let mut paired = self.paired.lock().unwrap();
        let mut updated = paired.clone();
        updated.retain(|d| d.device != device);
        updated.push(Paired {
            device,
            name: name.clone(),
            role,
            token_hash: token_hash(&token),
            bound_screen_id: None,
        });
        if !self.store.save_paired(&updated) {
            return Err("Не удалось сохранить сопряжение.");
        }
        *paired = updated;
        self.store.journal(
            &json!({"at": now_ms(), "event": "paired", "name": name, "role": role.as_str()}).to_string(),
        );
        conn.close = true;
        Ok(vec![WsFromNode::Paired { token, role }.encode()])
    }

    fn on_ws_message(self: &Arc<Self>, text: &str, conn: &mut WsConn) -> Vec<String> {
        let Some(message) = WsToNode::decode(text) else {
            return Vec::new();
        };
        match message {
            WsToNode::Pair { code, device, name, role } => {
                let mut p = self.pairing.lock().unwrap();
                if code != p.code {
                    p.failures += 1;
                    if p.failures >= MAX_FAILURES {
                        self.rotate(&mut p);
                    }
                    return Self::refuse_ws(conn, "Неверный код сопряжения. Код показан на экране узла.");
                }
                match self.register_device(conn, device, name, role) {
                    Ok(reply) => {
                        self.rotate(&mut p);
                        reply
                    }
                    Err(reason) => Self::refuse_ws(conn, reason),
                }
            }
            WsToNode::RequestPair { device, name, role, tag } => {
                let Some(approve) = &self.approve else {
                    return Self::refuse_ws(conn, "Узел принимает сопряжение только по коду.");
                };
                if let Err(reason) = approve(&name, role, &tag) {
                    return Self::refuse_ws(conn, &reason);
                }
                self.register_device(conn, device, name, role)
                    .unwrap_or_else(|reason| Self::refuse_ws(conn, reason))
            }
            WsToNode::Hello { device, token, subscribe_points } => {
                if conn.peer.is_some() {
                    return Vec::new();
                }
                let hash = token_hash(&token);
                let ok = self
                    .paired
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|p| p.device == device && p.token_hash == hash);
                if !ok {
                    return Self::refuse_ws(conn, "Сопрягите устройство с узлом.");
                }
                let (tx, rx) = mpsc::channel();
                let id = self.next_peer.fetch_add(1, Ordering::Relaxed);
                self.peers
                    .lock()
                    .unwrap()
                    .insert(id, WsPeer { subscribe_points, tx });
                conn.peer = Some(id);
                conn.rx = Some(rx);
                vec![
                    WsFromNode::Welcome {
                        revision: self.revision.load(Ordering::Relaxed),
                        node_name: self.config.node_name.clone(),
                        bufet_connected: self.order_board.is_connected(),
                    }
                    .encode(),
                ]
            }
            WsToNode::Ping => vec![WsFromNode::Pong.encode()],
        }
    }

    fn broadcast<F>(&self, filter: F, frame: &str)
    where
        F: Fn(&WsPeer) -> bool,
    {
        let mut peers = self.peers.lock().unwrap();
        peers.retain(|_, peer| {
            if filter(peer) {
                peer.tx.send(frame.to_owned()).is_ok()
            } else {
                true
            }
        });
    }

    fn authenticate_http(&self, head: &HttpHead) -> Option<Paired> {
        let auth = head.header(headers::AUTHORIZATION)?;
        let token = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))?
            .trim();
        let device = head.header(headers::DEVICE_ID)?.trim();
        let hash = token_hash(token);
        self.paired
            .lock()
            .unwrap()
            .iter()
            .find(|p| p.device == device && p.token_hash == hash)
            .cloned()
    }

    fn bind_player_screen_if_needed(&self, device: &str, screen_id: &str) -> bool {
        let mut paired = self.paired.lock().unwrap();
        let Some(entry) = paired.iter_mut().find(|p| p.device == device) else {
            return false;
        };
        match &entry.bound_screen_id {
            Some(bound) => bound == screen_id,
            None => {
                entry.bound_screen_id = Some(screen_id.to_owned());
                let updated = paired.clone();
                let _ = self.store.save_paired(&updated);
                true
            }
        }
    }

    fn handle_http<S: Read + Write>(
        self: &Arc<Self>,
        head: &HttpHead,
        stream: &mut PrefixedStream<S>,
        close: bool,
    ) {
        let Ok(mut body) = BodyReader::from_head(stream, head) else {
            let _ = write_json(stream, 400, &[], &json!({"error": "Некорректное тело запроса."}), true);
            return;
        };

        // Сначала проверяем авторизацию (кроме явных ошибок разбора).
        let Some(peer) = self.authenticate_http(head) else {
            body.drain();
            let _ = write_json(stream, 401, &[], &json!({"error": "Требуется сопряжение с узлом."}), close);
            return;
        };

        let path = head.path.as_str();
        let method = head.method.as_str();

        if path == "/api/v1/health" && method == "GET" {
            body.drain();
            let rev = self.revision.load(Ordering::Relaxed);
            let _ = write_json(
                stream,
                200,
                &[],
                &json!({
                    "ok": true,
                    "protocolVersion": vitrina_link::PROTOCOL_VERSION,
                    "nodeName": self.config.node_name,
                    "revision": rev,
                    "role": peer.role,
                    "bufetConnected": self.order_board.is_connected(),
                }),
                close,
            );
            return;
        }

        if path == "/api/v1/snapshot" && method == "GET" {
            body.drain();
            let (snapshot, rev) = self.snapshot_json();
            let etag = format_etag(rev);
            let rev_s = rev.to_string();
            let _ = write_json(
                stream,
                200,
                &[(headers::ETAG, &etag), (headers::REVISION, &rev_s)],
                &snapshot,
                close,
            );
            return;
        }

        if let Some(rest) = path.strip_prefix("/api/v1/manifest/") {
            let Some((kind_raw, id_raw)) = rest.split_once('/') else {
                body.drain();
                let _ = write_json(stream, 404, &[], &json!({"error": "Запись не найдена."}), close);
                return;
            };
            let Some(kind) = ManifestKind::parse(kind_raw) else {
                body.drain();
                let _ = write_json(stream, 404, &[], &json!({"error": "Неизвестный тип записи."}), close);
                return;
            };
            let Some(id) = vitrina_link::normalize_uuid(id_raw) else {
                body.drain();
                let _ = write_json(stream, 400, &[], &json!({"error": "Некорректный UUID."}), close);
                return;
            };
            match method {
                "PUT" => self.handle_put_manifest(head, &peer, kind, &id, body, close),
                "DELETE" => {
                    body.drain();
                    self.handle_delete_manifest(&peer, kind, &id, stream, close);
                }
                _ => {
                    body.drain();
                    let _ = write_json(stream, 405, &[], &json!({"error": "Метод не поддерживается."}), close);
                }
            }
            return;
        }

        if let Some(id_raw) = path.strip_prefix("/api/v1/media/") {
            let Some(id) = vitrina_link::normalize_uuid(id_raw) else {
                body.drain();
                let _ = write_json(stream, 400, &[], &json!({"error": "Некорректный UUID медиа."}), close);
                return;
            };
            match method {
                "PUT" => self.handle_put_media(head, &peer, &id, body, close),
                "GET" => {
                    body.drain();
                    self.handle_get_media(head, &id, stream, close);
                }
                "DELETE" => {
                    body.drain();
                    self.handle_delete_media(&peer, &id, stream, close);
                }
                _ => {
                    body.drain();
                    let _ = write_json(stream, 405, &[], &json!({"error": "Метод не поддерживается."}), close);
                }
            }
            return;
        }

        if let Some(point_raw) = path.strip_prefix("/api/v1/order-board/") {
            body.drain();
            if method != "GET" {
                let _ = write_json(stream, 405, &[], &json!({"error": "Метод не поддерживается."}), close);
                return;
            }
            let Ok(point_id) = point_raw.parse::<i64>() else {
                let _ = write_json(stream, 400, &[], &json!({"error": "Некорректный pointID."}), close);
                return;
            };
            match self.order_board.snapshot(point_id) {
                Some(snap) => {
                    let _ = write_json(stream, 200, &[], &json!(snap), close);
                }
                None => {
                    let _ = write_json(stream, 404, &[], &json!({"error": "Нет данных табло для точки."}), close);
                }
            }
            return;
        }

        body.drain();
        let _ = write_json(stream, 404, &[], &json!({"error": "Маршрут не найден."}), close);
    }

    fn snapshot_json(&self) -> (Value, u64) {
        let rev = self.revision.load(Ordering::Relaxed);
        let manifest = self.manifest.lock().unwrap();
        let mut screens = Vec::new();
        let mut playlists = Vec::new();
        let mut groups = Vec::new();
        let mut statuses = Vec::new();
        let mut assets = Vec::new();
        for ((kind, _), (_, value)) in manifest.iter() {
            match kind {
                ManifestKind::Screen => screens.push(value.clone()),
                ManifestKind::Playlist => playlists.push(value.clone()),
                ManifestKind::Group => groups.push(value.clone()),
                ManifestKind::Status => statuses.push(value.clone()),
                ManifestKind::Asset => assets.push(value.clone()),
            }
        }
        (
            json!({
                "revision": rev,
                "screens": screens,
                "playlists": playlists,
                "groups": groups,
                "statuses": statuses,
                "assets": assets,
            }),
            rev,
        )
    }

    fn handle_put_manifest<S: Read + Write>(
        &self,
        head: &HttpHead,
        peer: &Paired,
        kind: ManifestKind,
        id: &str,
        mut body: BodyReader<'_, S>,
        close: bool,
    ) {
        let allowed = match peer.role {
            ClientRole::Panel => true,
            ClientRole::Player => {
                matches!(kind, ManifestKind::Screen | ManifestKind::Status)
                    && self.bind_player_screen_if_needed(&peer.device, id)
            }
        };
        if !allowed {
            body.drain();
            let stream = match body {
                BodyReader::Fixed { stream, .. } | BodyReader::Chunked { stream, .. } => stream,
            };
            let _ = write_json(stream, 403, &[], &json!({"error": "Недостаточно прав для записи."}), close);
            return;
        }

        let raw = match body.read_all_bounded(vitrina_link::MAX_MANIFEST_BYTES) {
            Ok(b) => b,
            Err(ReadBodyError::TooLarge) => {
                let stream = match body {
                    BodyReader::Fixed { stream, .. } | BodyReader::Chunked { stream, .. } => stream,
                };
                let _ = write_json(stream, 413, &[], &json!({"error": "Запись превышает лимит размера."}), true);
                return;
            }
            Err(ReadBodyError::Io(_)) => return,
        };
        let stream = match body {
            BodyReader::Fixed { stream, .. } | BodyReader::Chunked { stream, .. } => stream,
        };

        let Ok(incoming) = serde_json::from_slice::<Value>(&raw) else {
            let _ = write_json(stream, 400, &[], &json!({"error": "Некорректный JSON."}), close);
            return;
        };
        let Some(obj) = incoming.as_object() else {
            let _ = write_json(stream, 400, &[], &json!({"error": "Ожидался JSON-объект."}), close);
            return;
        };
        if let Some(body_id) = obj.get("id").and_then(Value::as_str)
            && vitrina_link::normalize_uuid(body_id).as_deref() != Some(id)
        {
            let _ = write_json(stream, 400, &[], &json!({"error": "Поле id не совпадает с URL."}), close);
            return;
        }

        let if_match = head.header(headers::IF_MATCH).and_then(parse_etag_match);

        enum PutOutcome {
            Saved { rev: u64, value: Value },
            KeepExisting { rev: u64, value: Value },
            Conflict { rev: u64, value: Option<Value> },
            IoError,
        }

        let outcome = {
            let mut manifest = self.manifest.lock().unwrap();
            let key = (kind, id.to_owned());
            let existing = manifest.get(&key).cloned();
            let current_rev = existing.as_ref().map(|(r, _)| *r).unwrap_or(0);

            if let Some(expected) = if_match
                && expected != current_rev
            {
                PutOutcome::Conflict {
                    rev: current_rev,
                    value: existing.map(|(_, v)| v),
                }
            } else if let Some((existing_rev, existing_val)) = &existing
                && !incoming_wins_conflict(kind, existing_val, &incoming)
            {
                PutOutcome::KeepExisting {
                    rev: *existing_rev,
                    value: existing_val.clone(),
                }
            } else {
                let next_rev = self.revision.fetch_add(1, Ordering::Relaxed) + 1;
                if self.store.save_record(kind, id, next_rev, &incoming).is_err() {
                    PutOutcome::IoError
                } else {
                    manifest.insert(key, (next_rev, incoming.clone()));
                    PutOutcome::Saved { rev: next_rev, value: incoming }
                }
            }
        };

        match outcome {
            PutOutcome::Saved { rev, value } => {
                let etag = format_etag(rev);
                let rev_s = rev.to_string();
                let frame = match kind {
                    ManifestKind::Status => WsFromNode::StatusChanged {
                        screen_id: id.to_owned(),
                        revision: rev,
                    }
                    .encode(),
                    _ => WsFromNode::ManifestChanged {
                        kind,
                        id: id.to_owned(),
                        revision: rev,
                        deleted: false,
                    }
                    .encode(),
                };
                self.broadcast(|_| true, &frame);
                let _ = write_json(
                    stream,
                    200,
                    &[(headers::ETAG, &etag), (headers::REVISION, &rev_s)],
                    &value,
                    close,
                );
            }
            PutOutcome::KeepExisting { rev, value } => {
                let etag = format_etag(rev);
                let rev_s = rev.to_string();
                let _ = write_json(
                    stream,
                    200,
                    &[(headers::ETAG, &etag), (headers::REVISION, &rev_s)],
                    &value,
                    close,
                );
            }
            PutOutcome::Conflict { rev, value } => {
                let etag = format_etag(rev);
                let _ = write_json(
                    stream,
                    409,
                    &[(headers::ETAG, &etag)],
                    &json!({
                        "error": "conflict",
                        "etag": etag,
                        "revision": rev,
                        "current": value,
                    }),
                    close,
                );
            }
            PutOutcome::IoError => {
                let _ = write_json(stream, 500, &[], &json!({"error": "Не удалось сохранить запись."}), close);
            }
        }
    }

    fn handle_delete_manifest<S: Write>(
        &self,
        peer: &Paired,
        kind: ManifestKind,
        id: &str,
        stream: &mut PrefixedStream<S>,
        close: bool,
    ) {
        if peer.role != ClientRole::Panel {
            let _ = write_json(stream, 403, &[], &json!({"error": "Удаление доступно только панели."}), close);
            return;
        }
        let mut status_removed = false;
        let next_rev = {
            let mut manifest = self.manifest.lock().unwrap();
            let removed = manifest.remove(&(kind, id.to_owned())).is_some();
            if self.store.remove_record(kind, id).is_err() {
                let _ = write_json(stream, 500, &[], &json!({"error": "Не удалось удалить запись."}), close);
                return;
            }
            if kind == ManifestKind::Screen && manifest.remove(&(ManifestKind::Status, id.to_owned())).is_some() {
                let _ = self.store.remove_record(ManifestKind::Status, id);
                status_removed = true;
            }
            if removed || status_removed {
                Some(self.revision.fetch_add(1, Ordering::Relaxed) + 1)
            } else {
                None
            }
        };
        if let Some(rev) = next_rev {
            let frame = WsFromNode::ManifestChanged {
                kind,
                id: id.to_owned(),
                revision: rev,
                deleted: true,
            }
            .encode();
            self.broadcast(|_| true, &frame);
            if status_removed {
                let status_frame = WsFromNode::ManifestChanged {
                    kind: ManifestKind::Status,
                    id: id.to_owned(),
                    revision: rev,
                    deleted: true,
                }
                .encode();
                self.broadcast(|_| true, &status_frame);
            }
        }
        let _ = write_response(stream, 204, &[], &[], close);
    }

    fn handle_put_media<S: Read + Write>(
        &self,
        head: &HttpHead,
        peer: &Paired,
        id: &str,
        mut body: BodyReader<'_, S>,
        close: bool,
    ) {
        if peer.role != ClientRole::Panel {
            body.drain();
            let stream = match body {
                BodyReader::Fixed { stream, .. } | BodyReader::Chunked { stream, .. } => stream,
            };
            let _ = write_json(stream, 403, &[], &json!({"error": "Загрузка медиа доступна только панели."}), close);
            return;
        }

        let Some(ext) = head.header(headers::FILE_EXTENSION).map(str::to_owned) else {
            body.drain();
            let stream = match body {
                BodyReader::Fixed { stream, .. } | BodyReader::Chunked { stream, .. } => stream,
            };
            let _ = write_json(stream, 400, &[], &json!({"error": "Отсутствует заголовок X-Vitrina-Ext."}), close);
            return;
        };
        if let Some(len) = head.content_length()
            && len > MAX_MEDIA_BYTES
        {
            let stream = match body {
                BodyReader::Fixed { stream, .. } | BodyReader::Chunked { stream, .. } => stream,
            };
            let _ = write_json(stream, 413, &[], &json!({"error": "Файл превышает 500 МиБ."}), true);
            return;
        }
        let expected_sha = head.header(headers::CONTENT_SHA256).map(str::to_owned);
        let result = self
            .store
            .put_media(id, &ext, expected_sha.as_deref(), &mut body);
        let stream = match body {
            BodyReader::Fixed { stream, .. } | BodyReader::Chunked { stream, .. } => stream,
        };

        match result {
            Ok(put) => {
                let etag = format!("\"{}\"", put.sha256);
                let _ = write_json(
                    stream,
                    200,
                    &[(headers::ETAG, &etag), (headers::CONTENT_SHA256, &put.sha256)],
                    &json!({
                        "id": id,
                        "sha256": put.sha256,
                        "byteCount": put.byte_count,
                    }),
                    close,
                );
            }
            Err(MediaPutError::InvalidExt) => {
                let _ = write_json(stream, 400, &[], &crate::store::json_invalid_ext_error(), close);
            }
            Err(MediaPutError::HashMismatch) => {
                let _ = write_json(stream, 400, &[], &json!({"error": "SHA-256 файла не совпал."}), close);
            }
            Err(MediaPutError::TooLarge) => {
                let _ = write_json(stream, 413, &[], &json!({"error": "Файл превышает 500 МиБ."}), true);
            }
            Err(MediaPutError::Io(_)) => {
                let _ = write_json(stream, 500, &[], &json!({"error": "Не удалось сохранить медиафайл."}), true);
            }
        }
    }

    fn handle_get_media<S: Write>(
        &self,
        head: &HttpHead,
        id: &str,
        stream: &mut PrefixedStream<S>,
        close: bool,
    ) {
        let Ok(Some(mut media)) = self.store.open_media(id) else {
            let _ = write_json(stream, 404, &[], &json!({"error": "Медиафайл не найден."}), close);
            return;
        };
        let total = media.len;
        let etag = format!("\"{}\"", media.sha256);
        let ctype = media_content_type(&media.ext);

        let (status, start, end, content_range) = if let Some(range_hdr) = head.header("range") {
            let Some((s, e)) = parse_byte_range(range_hdr, total) else {
                let cr = format!("bytes */{total}");
                let _ = write_response(stream, 416, &[("Content-Range", &cr)], &[], close);
                return;
            };
            (206u16, s, e, Some(format!("bytes {s}-{e}/{total}")))
        } else if total == 0 {
            let _ = write_response(
                stream,
                200,
                &[
                    ("Content-Type", ctype),
                    ("Accept-Ranges", "bytes"),
                    (headers::ETAG, &etag),
                    (headers::CONTENT_SHA256, &media.sha256),
                ],
                &[],
                close,
            );
            return;
        } else {
            (200u16, 0, total - 1, None)
        };

        let send_len = end - start + 1;
        let conn_val = if close { "close" } else { "keep-alive" };
        let mut resp_head = format!(
            "HTTP/1.1 {status} {}\r\nContent-Type: {ctype}\r\nAccept-Ranges: bytes\r\nContent-Length: {send_len}\r\n{}: {etag}\r\n{}: {}\r\nConnection: {conn_val}\r\n",
            crate::http::status_reason(status),
            headers::ETAG,
            headers::CONTENT_SHA256,
            media.sha256,
        );
        if let Some(cr) = &content_range {
            resp_head.push_str(&format!("Content-Range: {cr}\r\n"));
        }
        resp_head.push_str("\r\n");
        if stream.write_all(resp_head.as_bytes()).is_err() {
            return;
        }

        // Пропускаем байты до `start` и отдаём ровно `send_len` потоково по 64 КиБ.
        if start > 0 && io::copy(&mut media.reader.by_ref().take(start), &mut io::sink()).is_err() {
            return;
        }
        let mut remaining = send_len;
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let cap = (remaining as usize).min(buf.len());
            let Ok(n) = media.reader.read(&mut buf[..cap]) else {
                return;
            };
            if n == 0 {
                break;
            }
            if stream.write_all(&buf[..n]).is_err() {
                return;
            }
            remaining -= n as u64;
        }
        let _ = stream.flush();
    }

    fn handle_delete_media<S: Write>(
        &self,
        peer: &Paired,
        id: &str,
        stream: &mut PrefixedStream<S>,
        close: bool,
    ) {
        if peer.role != ClientRole::Panel {
            let _ = write_json(stream, 403, &[], &json!({"error": "Удаление медиа доступно только панели."}), close);
            return;
        }
        match self.store.delete_media(id) {
            Ok(_) => {
                let _ = write_response(stream, 204, &[], &[], close);
            }
            Err(_) => {
                let _ = write_json(stream, 500, &[], &json!({"error": "Не удалось удалить медиафайл."}), close);
            }
        }
    }

    pub fn record_key_name(kind: ManifestKind, id: &str) -> String {
        record_key(kind, id)
    }
}
