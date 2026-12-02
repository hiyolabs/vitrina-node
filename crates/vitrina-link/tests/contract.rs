use serde::Deserialize;
use std::path::PathBuf;
use vitrina_link::proto::{GuestBoardSnapshot, GuestBoardState};

fn fixtures_dir() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let standalone = manifest.join("../../contract/fixtures");
    if standalone.is_dir() {
        standalone
    } else {
        manifest.join("../../../contract/fixtures")
    }
}

fn read_fixture(name: &str) -> String {
    let path = fixtures_dir().join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NodeProtocolFixture {
    protocol_version: u32,
    default_port: u16,
    service_type: String,
    cert_common_name: String,
    txt_keys: Vec<String>,
    roles: Vec<String>,
    approval_modes: Vec<String>,
    pairing_code_length: usize,
    short_fingerprint_length: usize,
    ws_path: String,
    api_base_path: String,
    ping_interval_seconds: f64,
    silence_timeout_seconds: f64,
    order_board_default_idle_delay_seconds: u32,
    order_board_offline_timeout_seconds: f64,
    order_board_unavailable_issue: String,
    max_manifest_bytes: usize,
    manifest_kinds: Vec<String>,
    endpoints: EndpointsFixture,
    headers: HeadersFixture,
    ws_client_types: Vec<String>,
    ws_server_types: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EndpointsFixture {
    health: String,
    snapshot: String,
    record_put: String,
    record_delete: String,
    media_put: String,
    media_get: String,
    media_delete: String,
    order_board_get: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeadersFixture {
    authorization: String,
    #[serde(rename = "deviceID")]
    device_id: String,
    revision: String,
    if_match: String,
    etag: String,
    #[serde(rename = "contentSHA256")]
    content_sha256: String,
    file_extension: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnumsFixture {
    sync_backend: Vec<String>,
    order_board_mode: Vec<String>,
    guest_board_state: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PairingLinksFixture {
    accepted: Vec<PairingLinkEntry>,
    built: Vec<PairingLinkEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairingLinkEntry {
    url: String,
    node_fingerprint: Option<String>,
}

#[test]
fn node_protocol_matches_contract_fixture() {
    let f: NodeProtocolFixture = serde_json::from_str(&read_fixture("node-protocol.json")).unwrap();
    assert_eq!(f.protocol_version, vitrina_link::PROTOCOL_VERSION);
    assert_eq!(f.default_port, vitrina_link::DEFAULT_PORT);
    assert_eq!(f.service_type, vitrina_link::SERVICE);
    assert_eq!(f.cert_common_name, vitrina_link::CERT_NAME);
    assert_eq!(f.txt_keys, vitrina_link::TXT_KEYS);
    assert_eq!(f.roles, vitrina_link::ROLES);
    assert_eq!(f.approval_modes, vitrina_link::APPROVAL_MODES);
    assert_eq!(f.pairing_code_length, vitrina_link::PAIRING_CODE_LENGTH);
    assert_eq!(f.short_fingerprint_length, vitrina_link::SHORT_FINGERPRINT_LENGTH);
    assert_eq!(f.ws_path, vitrina_link::WS_PATH);
    assert_eq!(f.api_base_path, vitrina_link::API_BASE_PATH);
    assert_eq!(f.ping_interval_seconds, vitrina_link::PING_INTERVAL_SECONDS);
    assert_eq!(f.silence_timeout_seconds, vitrina_link::SILENCE_TIMEOUT_SECONDS);
    assert_eq!(
        f.order_board_default_idle_delay_seconds,
        vitrina_link::ORDER_BOARD_DEFAULT_IDLE_DELAY_SECONDS
    );
    assert_eq!(
        f.order_board_offline_timeout_seconds,
        vitrina_link::ORDER_BOARD_OFFLINE_TIMEOUT_SECONDS
    );
    assert_eq!(f.order_board_unavailable_issue, vitrina_link::ORDER_BOARD_UNAVAILABLE_ISSUE);
    assert_eq!(f.max_manifest_bytes, vitrina_link::MAX_MANIFEST_BYTES);
    assert_eq!(f.manifest_kinds, vitrina_link::MANIFEST_KINDS);
    assert_eq!(f.endpoints.health, vitrina_link::endpoints::HEALTH);
    assert_eq!(f.endpoints.snapshot, vitrina_link::endpoints::SNAPSHOT);
    assert_eq!(f.endpoints.record_put, vitrina_link::endpoints::RECORD_PUT);
    assert_eq!(f.endpoints.record_delete, vitrina_link::endpoints::RECORD_DELETE);
    assert_eq!(f.endpoints.media_put, vitrina_link::endpoints::MEDIA_PUT);
    assert_eq!(f.endpoints.media_get, vitrina_link::endpoints::MEDIA_GET);
    assert_eq!(f.endpoints.media_delete, vitrina_link::endpoints::MEDIA_DELETE);
    assert_eq!(f.endpoints.order_board_get, vitrina_link::endpoints::ORDER_BOARD_GET);
    assert_eq!(f.headers.authorization, vitrina_link::headers::AUTHORIZATION);
    assert_eq!(f.headers.device_id, vitrina_link::headers::DEVICE_ID);
    assert_eq!(f.headers.revision, vitrina_link::headers::REVISION);
    assert_eq!(f.headers.if_match, vitrina_link::headers::IF_MATCH);
    assert_eq!(f.headers.etag, vitrina_link::headers::ETAG);
    assert_eq!(f.headers.content_sha256, vitrina_link::headers::CONTENT_SHA256);
    assert_eq!(f.headers.file_extension, vitrina_link::headers::FILE_EXTENSION);
    assert_eq!(f.ws_client_types, vitrina_link::WS_CLIENT_TYPES);
    assert_eq!(f.ws_server_types, vitrina_link::WS_SERVER_TYPES);
}

#[test]
fn guest_board_matches_contract_fixture() {
    let raw = read_fixture("guest-board.json");
    let expected: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let parsed: GuestBoardSnapshot = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed.point_id, 48679);
    assert_eq!(parsed.state, GuestBoardState::Active);
    let reencoded = serde_json::to_value(&parsed).unwrap();
    assert_eq!(reencoded, expected);

    let unknown_state = serde_json::json!({
        "pointID": 1,
        "revision": 1,
        "updatedAt": 0.0,
        "state": "paused_future",
        "sourceConnected": true
    });
    let fallback: GuestBoardSnapshot = serde_json::from_value(unknown_state).unwrap();
    assert_eq!(fallback.state, GuestBoardState::Idle);
}

#[test]
fn enums_and_pairing_fingerprints_match_contract() {
    let enums: EnumsFixture = serde_json::from_str(&read_fixture("enums.json")).unwrap();
    assert!(enums.sync_backend.contains(&"localNode".to_string()));
    assert!(enums.order_board_mode.contains(&"switch".to_string()));
    assert_eq!(enums.guest_board_state, vec!["active", "idle"]);

    let links: PairingLinksFixture = serde_json::from_str(&read_fixture("pairing-links.json")).unwrap();
    for entry in links.accepted.into_iter().chain(links.built) {
        let query = entry.url.trim().split('?').nth(1).unwrap_or("");
        let n = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(k, _)| *k == "n")
            .and_then(|(_, v)| vitrina_link::normalize_short_fingerprint(v));
        assert_eq!(n, entry.node_fingerprint, "{}", entry.url);
    }
}
