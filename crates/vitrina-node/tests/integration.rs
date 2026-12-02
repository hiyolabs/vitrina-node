use serde_json::json;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use vitrina_link::client::{self, ClientError, HttpClient, WsLink, WsSink};
use vitrina_link::proto::{
    ClientRole, GuestBoardOrder, GuestBoardSnapshot, GuestBoardState, ManifestKind,
};
use vitrina_node::cert::Identity;
use vitrina_node::config::NodeConfig;
use vitrina_node::order_board::InMemoryOrderBoardSource;
use vitrina_node::server::{Approval, Node};
use vitrina_node::store::DirStore;

struct TestServer {
    addr: String,
    fingerprint: String,
    node: Arc<Node>,
    board_source: Arc<InMemoryOrderBoardSource>,
    stop: Arc<AtomicBool>,
    dir: PathBuf,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TestServer {
    fn start(tag: &str, approve: Option<Approval>) -> Self {
        let dir = std::env::temp_dir().join(format!("vitrina-node-int-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let id = Identity::load_or_create(&dir).unwrap();
        let tls = id.server_config().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let addr = format!("127.0.0.1:{port}");
        let cfg = NodeConfig {
            node_name: format!("Тест {tag}"),
            port,
            bind: "127.0.0.1".into(),
            bufet_point_id: Some(48679),
            idle_delay_seconds: 15,
        };
        let board_source = Arc::new(InMemoryOrderBoardSource::new(true));
        let node = Node::new(
            Box::new(DirStore(dir.clone())),
            cfg,
            id.fingerprint.clone(),
            board_source.clone(),
            Box::new(|_| {}),
            approve,
        );
        let stop = Arc::new(AtomicBool::new(false));
        let node_c = node.clone();
        let stop_c = stop.clone();
        let handle = std::thread::spawn(move || node_c.serve_until(listener, tls, stop_c));

        Self {
            addr,
            fingerprint: id.fingerprint,
            node,
            board_source,
            stop,
            dir,
            handle: Some(handle),
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn pairing_code_rotation_fingerprint_pin_and_approval() {
    let seen_tag = Arc::new(Mutex::new(None::<String>));
    let seen_tag_c = seen_tag.clone();
    let srv = TestServer::start(
        "pair",
        Some(Box::new(move |name, role, tag| {
            assert_eq!(name, "TV Зал");
            assert_eq!(role, ClientRole::Player);
            *seen_tag_c.lock().unwrap() = Some(tag.to_owned());
            Ok(())
        })),
    );

    // Чужой отпечаток отвергается до отправки кода.
    let bad_fp = "0".repeat(64);
    let err = client::pair(&srv.addr, &srv.node.pair_code(), "d1", "iPhone", ClientRole::Panel, Some(&bad_fp))
        .unwrap_err();
    assert_eq!(err, ClientError::WrongNode);

    // Пять неверных кодов ротируют код сопряжения.
    let initial = srv.node.pair_code();
    for _ in 0..5 {
        let wrong = if initial == "000000" { "111111" } else { "000000" };
        let res = client::pair(&srv.addr, wrong, "d1", "iPhone", ClientRole::Panel, Some(&srv.fingerprint));
        assert!(matches!(res, Err(ClientError::Refused(_))));
    }
    let rotated = srv.node.pair_code();
    assert_ne!(rotated, initial);

    // Верный код сопрягает и снова ротирует код.
    let paired = client::pair(
        &srv.addr,
        &rotated,
        "panel-1",
        "iPhone",
        ClientRole::Panel,
        Some(&srv.fingerprint),
    )
    .unwrap();
    assert_eq!(paired.role, ClientRole::Panel);
    assert_eq!(paired.fingerprint, srv.fingerprint);
    assert_ne!(srv.node.pair_code(), rotated);

    // Запрос подтверждения в консоли с 8-hex меткой.
    let tv = client::request_pair(
        &srv.addr,
        "tv-1",
        "TV Зал",
        ClientRole::Player,
        "A1B2C3D4",
        &srv.fingerprint,
    )
    .unwrap();
    assert_eq!(tv.role, ClientRole::Player);
    assert_eq!(seen_tag.lock().unwrap().as_deref(), Some("A1B2C3D4"));
}

#[test]
fn roles_enforce_panel_vs_player_boundaries() {
    let srv = TestServer::start("roles", None);
    let panel = client::pair(&srv.addr, &srv.node.pair_code(), "panel-1", "iPhone", ClientRole::Panel, None).unwrap();
    let player = client::pair(&srv.addr, &srv.node.pair_code(), "tv-1", "Apple TV", ClientRole::Player, None).unwrap();

    let panel_http = HttpClient::new(&srv.addr, "panel-1", &panel.token, &panel.fingerprint);
    let player_http = HttpClient::new(&srv.addr, "tv-1", &player.token, &player.fingerprint);

    let screen_id = "5C1E3A70-0B5D-4F2C-9A61-2D7E8F904A11";
    let other_screen_id = "6D2F4B81-1C6E-4A3D-8B72-3E8F9A0B1C22";
    let playlist_id = "8F2A6B14-3C47-4E9D-B0A5-71C2D3E4F560";

    // Player может писать свой screen и status.
    player_http
        .put_manifest(
            ManifestKind::Screen,
            screen_id,
            &json!({"id": screen_id, "name": "Apple TV", "pairingState": "pending", "pairingCode": "AB3K9Z"}),
            None,
        )
        .unwrap();
    player_http
        .put_manifest(
            ManifestKind::Status,
            screen_id,
            &json!({"id": screen_id, "updatedAt": 812971800.25}),
            None,
        )
        .unwrap();

    // Player НЕ может писать чужой screen, playlist или загружать медиа.
    let err_other = player_http
        .put_manifest(
            ManifestKind::Screen,
            other_screen_id,
            &json!({"id": other_screen_id, "name": "Чужой", "pairingState": "pending"}),
            None,
        )
        .unwrap_err();
    assert!(matches!(err_other, ClientError::Http { status: 403, .. }));

    let err_playlist = player_http
        .put_manifest(
            ManifestKind::Playlist,
            playlist_id,
            &json!({"id": playlist_id, "name": "Взлом", "slides": []}),
            None,
        )
        .unwrap_err();
    assert!(matches!(err_playlist, ClientError::Http { status: 403, .. }));

    let err_media = player_http.put_media("1B2C3D4E-5F60-4718-9A2B-3C4D5E6F7081", "png", b"abc", None).unwrap_err();
    assert!(matches!(err_media, ClientError::Http { status: 403, .. }));

    let err_del = player_http.delete_manifest(ManifestKind::Screen, screen_id).unwrap_err();
    assert!(matches!(err_del, ClientError::Http { status: 403, .. }));

    // Panel может всё.
    panel_http
        .put_manifest(
            ManifestKind::Playlist,
            playlist_id,
            &json!({"id": playlist_id, "name": "Меню", "slides": []}),
            None,
        )
        .unwrap();
}

#[test]
fn manifest_preserves_foreign_fields_checks_if_match_conflicts_and_cascades_delete() {
    let srv = TestServer::start("manifest", None);
    let panel = client::pair(&srv.addr, &srv.node.pair_code(), "p1", "iPhone", ClientRole::Panel, None).unwrap();
    let http = HttpClient::new(&srv.addr, "p1", &panel.token, &panel.fingerprint);

    let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let standalone = manifest.join("../../contract/fixtures/forward/screen-order-board-unknown.json");
    let forward_path = if standalone.is_file() {
        standalone
    } else {
        manifest.join("../../../contract/fixtures/forward/screen-order-board-unknown.json")
    };
    let forward_raw = std::fs::read_to_string(forward_path).unwrap();
    let forward_val: serde_json::Value = serde_json::from_str(&forward_raw).unwrap();
    let screen_id = "5C1E3A70-0B5D-4F2C-9A61-2D7E8F904A11";

    let (_, etag1) = http.put_manifest(ManifestKind::Screen, screen_id, &forward_val, None).unwrap();
    let (snap, _) = http.snapshot().unwrap();
    let saved_screen = &snap["screens"][0];
    assert_eq!(saved_screen["futureFlag"], "ok");
    assert_eq!(saved_screen["orderBoard"]["mode"], "split");
    assert_eq!(saved_screen["orderBoard"]["showClock"], true);

    // Неверный If-Match -> 409 Conflict.
    let err_conflict = http
        .put_manifest(ManifestKind::Screen, screen_id, &forward_val, Some("\"rev-999\""))
        .unwrap_err();
    assert!(matches!(err_conflict, ClientError::Http { status: 409, .. }));

    // Правило конфликтов: paired не откатывается к pending.
    let pending = json!({"id": screen_id, "name": "ТВ", "pairingState": "pending", "pairingCode": "AB3K9Z"});
    let (resolved_screen, _) = http
        .put_manifest(ManifestKind::Screen, screen_id, &pending, Some(&etag1))
        .unwrap();
    assert_eq!(resolved_screen["pairingState"], "paired");

    // Правило конфликтов Status: старый updatedAt не затирает новый.
    http.put_manifest(
        ManifestKind::Status,
        screen_id,
        &json!({"id": screen_id, "updatedAt": 200.0, "model": "AppleTV14,1"}),
        None,
    )
    .unwrap();
    let (resolved_status, _) = http
        .put_manifest(
            ManifestKind::Status,
            screen_id,
            &json!({"id": screen_id, "updatedAt": 100.0, "model": "Old"}),
            None,
        )
        .unwrap();
    assert_eq!(resolved_status["updatedAt"], 200.0);
    assert_eq!(resolved_status["model"], "AppleTV14,1");

    // Удаление screen каскадно удаляет его status.
    http.delete_manifest(ManifestKind::Screen, screen_id).unwrap();
    let (snap_after, _) = http.snapshot().unwrap();
    assert!(snap_after["screens"].as_array().unwrap().is_empty());
    assert!(snap_after["statuses"].as_array().unwrap().is_empty());
}

#[test]
fn media_upload_range_sha256_and_garbage_collection() {
    let srv = TestServer::start("media", None);
    let panel = client::pair(&srv.addr, &srv.node.pair_code(), "p1", "iPhone", ClientRole::Panel, None).unwrap();
    let http = HttpClient::new(&srv.addr, "p1", &panel.token, &panel.fingerprint);

    let asset_media = "1B2C3D4E-5F60-4718-9A2B-3C4D5E6F7081";
    let asset_legacy = "2C3D4E5F-6071-4829-AB3C-4D5E6F708192";
    let asset_prev = "7A8B9C0D-1E2F-4A3B-8C4D-5E6F7A8B9C0D";
    let asset_orphan = "9A3B7C25-4D58-4F0E-81B6-82D3E4F5A671";

    let payload: Vec<u8> = (0..100u8).collect();
    let sha = vitrina_link::sha256_hex(&payload);

    // Неверный SHA-256 и path traversal в расширении отвергаются.
    let err_sha = http.put_media(asset_media, "png", &payload, Some(&"0".repeat(64))).unwrap_err();
    assert!(matches!(err_sha, ClientError::Http { status: 400, .. }));
    let err_ext = http.put_media(asset_media, "../sh", &payload, None).unwrap_err();
    assert!(matches!(err_ext, ClientError::Http { status: 400, .. }));

    // Успешная загрузка и чтение целиком + Range.
    let etag = http.put_media(asset_media, "png", &payload, Some(&sha)).unwrap();
    assert_eq!(etag, format!("\"{sha}\""));

    let full = http.get_media(asset_media, None).unwrap();
    assert_eq!(full.status, 200);
    assert_eq!(full.body, payload);

    let part = http.get_media(asset_media, Some("bytes=10-29")).unwrap();
    assert_eq!(part.status, 206);
    assert_eq!(part.content_range.as_deref(), Some("bytes 10-29/100"));
    assert_eq!(part.body, &payload[10..30]);

    let bad_range = http.get_media(asset_media, Some("bytes=100-110")).unwrap_err();
    assert!(matches!(bad_range, ClientError::Http { status: 416, .. }));

    // Загружаем файлы для legacy image, previousMedia и сироту.
    http.put_media(asset_legacy, "jpeg", b"legacy", None).unwrap();
    http.put_media(asset_prev, "jpeg", b"prev", None).unwrap();
    http.put_media(asset_orphan, "jpeg", b"orphan", None).unwrap();

    let playlist_id = "8F2A6B14-3C47-4E9D-B0A5-71C2D3E4F560";
    http.put_manifest(
        ManifestKind::Playlist,
        playlist_id,
        &json!({
            "id": playlist_id,
            "name": "Плейлист",
            "slides": [
                {
                    "id": "A0000000-0000-4000-8000-000000000001",
                    "title": "1",
                    "duration": 5,
                    "content": { "media": { "_0": { "assetID": asset_media } } },
                    "previousMedia": { "assetID": asset_prev }
                },
                {
                    "id": "A0000000-0000-4000-8000-000000000002",
                    "title": "2",
                    "duration": 5,
                    "content": { "image": { "_0": { "assetID": asset_legacy } } }
                }
            ]
        }),
        None,
    )
    .unwrap();

    // GC удаляет только сироту.
    let removed = srv.node.collect_media_garbage(Duration::ZERO).unwrap();
    assert_eq!(removed, 1);
    assert!(http.get_media(asset_media, None).is_ok());
    assert!(http.get_media(asset_legacy, None).is_ok());
    assert!(http.get_media(asset_prev, None).is_ok());
    assert!(matches!(http.get_media(asset_orphan, None), Err(ClientError::Http { status: 404, .. })));
}

#[test]
fn ws_push_and_order_board_endpoint() {
    let srv = TestServer::start("ws", None);
    let panel = client::pair(&srv.addr, &srv.node.pair_code(), "p1", "iPhone", ClientRole::Panel, None).unwrap();
    let tv = client::pair(&srv.addr, &srv.node.pair_code(), "tv1", "Apple TV", ClientRole::Player, None).unwrap();
    let panel_http = HttpClient::new(&srv.addr, "p1", &panel.token, &panel.fingerprint);
    let tv_http = HttpClient::new(&srv.addr, "tv1", &tv.token, &tv.fingerprint);

    #[derive(Debug)]
    enum Ev {
        Connected(bool),
        Manifest(ManifestKind, String, bool),
        Status(String),
        Board(GuestBoardSnapshot),
    }

    struct Sink(mpsc::Sender<Ev>);
    impl WsSink for Sink {
        fn connected(&self, on: bool, _: u64, _: &str, _: bool) {
            let _ = self.0.send(Ev::Connected(on));
        }
        fn manifest_changed(&self, kind: ManifestKind, id: &str, _: u64, deleted: bool) {
            let _ = self.0.send(Ev::Manifest(kind, id.to_owned(), deleted));
        }
        fn status_changed(&self, screen_id: &str, _: u64) {
            let _ = self.0.send(Ev::Status(screen_id.to_owned()));
        }
        fn order_board_changed(&self, snapshot: GuestBoardSnapshot) {
            let _ = self.0.send(Ev::Board(snapshot));
        }
        fn refused(&self, _: &str) {}
    }

    let (tx, rx) = mpsc::channel();
    let link = WsLink::start(
        &srv.addr,
        "tv1",
        &tv.token,
        &tv.fingerprint,
        vec![48679],
        Arc::new(Sink(tx)),
    );

    assert!(matches!(rx.recv_timeout(Duration::from_secs(3)), Ok(Ev::Connected(true))));

    // 404 до появления снимка табло.
    assert!(matches!(tv_http.get_order_board(48679), Err(ClientError::Http { status: 404, .. })));

    let playlist_id = "8F2A6B14-3C47-4E9D-B0A5-71C2D3E4F560";
    panel_http
        .put_manifest(ManifestKind::Playlist, playlist_id, &json!({"id": playlist_id, "name": "А", "slides": []}), None)
        .unwrap();
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(3)),
        Ok(Ev::Manifest(ManifestKind::Playlist, ref id, false)) if id == playlist_id
    ));

    let screen_id = "5C1E3A70-0B5D-4F2C-9A61-2D7E8F904A11";
    tv_http
        .put_manifest(ManifestKind::Status, screen_id, &json!({"id": screen_id, "updatedAt": 812971800.25}), None)
        .unwrap();
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(3)),
        Ok(Ev::Status(ref id)) if id == screen_id
    ));

    let snap = GuestBoardSnapshot {
        point_id: 48679,
        revision: 1,
        updated_at: 812_971_800.25,
        state: GuestBoardState::Active,
        source_connected: true,
        cooking: vec![GuestBoardOrder { number: "105".into(), pickup_slot: None }],
        ready: vec![GuestBoardOrder { number: "104".into(), pickup_slot: Some("B1".into()) }],
    };
    srv.board_source.set_snapshot(snap.clone());
    srv.node.publish_order_board(snap.clone());

    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(3)),
        Ok(Ev::Board(ref got)) if got == &snap
    ));
    assert_eq!(tv_http.get_order_board(48679).unwrap(), snap);

    // Чужая точка (999) не должна приходить этому подписчику.
    let other_snap = GuestBoardSnapshot { point_id: 999, ..snap };
    srv.node.publish_order_board(other_snap);
    assert!(rx.recv_timeout(Duration::from_millis(150)).is_err());

    link.stop();
}
