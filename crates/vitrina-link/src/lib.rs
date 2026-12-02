//! Протокол локального узла `vitrina-node` и клиентский TLS/HTTPS/WSS-слой.
//!
//! Узел объявляется в сети по Bonjour (`SERVICE`) и работает с самоподписанным
//! сертификатом: при сопряжении клиент запоминает SHA-256 отпечаток и проверяет
//! его при каждом следующем подключении.

pub mod client;
pub mod proto;

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_PORT: u16 = 47820;
pub const SERVICE: &str = "_vitrina-node._tcp";
pub const CERT_NAME: &str = "vitrina-node";

pub const TXT_KEYS: &[&str] = &["fp", "host", "port", "v", "name", "ver", "approval", "bufet"];
pub const ROLES: &[&str] = &["panel", "player"];
pub const APPROVAL_MODES: &[&str] = &["code", "console"];
pub const PAIRING_CODE_LENGTH: usize = 6;
pub const SHORT_FINGERPRINT_LENGTH: usize = 8;

pub const WS_PATH: &str = "/ws";
pub const API_BASE_PATH: &str = "/api/v1";
pub const PING_INTERVAL_SECONDS: f64 = 15.0;
pub const SILENCE_TIMEOUT_SECONDS: f64 = 45.0;
pub const ORDER_BOARD_DEFAULT_IDLE_DELAY_SECONDS: u32 = 15;
pub const ORDER_BOARD_OFFLINE_TIMEOUT_SECONDS: f64 = 30.0;
pub const ORDER_BOARD_UNAVAILABLE_ISSUE: &str = "orderBoardUnavailable";
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
pub const MANIFEST_KINDS: &[&str] = &["screen", "playlist", "asset", "group", "status"];

pub const WS_CLIENT_TYPES: &[&str] = &["pair", "request_pair", "hello", "ping"];
pub const WS_SERVER_TYPES: &[&str] = &[
    "paired",
    "welcome",
    "refused",
    "manifest_changed",
    "status_changed",
    "order_board_changed",
    "pong",
];

/// Смещение Apple reference date (`2001-01-01T00:00:00Z`) относительно Unix epoch.
pub const APPLE_REFERENCE_EPOCH_OFFSET: f64 = 978_307_200.0;

pub mod endpoints {
    pub const HEALTH: &str = "GET /api/v1/health";
    pub const SNAPSHOT: &str = "GET /api/v1/snapshot";
    pub const RECORD_PUT: &str = "PUT /api/v1/manifest/{kind}/{id}";
    pub const RECORD_DELETE: &str = "DELETE /api/v1/manifest/{kind}/{id}";
    pub const MEDIA_PUT: &str = "PUT /api/v1/media/{id}";
    pub const MEDIA_GET: &str = "GET /api/v1/media/{id}";
    pub const MEDIA_DELETE: &str = "DELETE /api/v1/media/{id}";
    pub const ORDER_BOARD_GET: &str = "GET /api/v1/order-board/{pointID}";
}

pub mod headers {
    pub const AUTHORIZATION: &str = "Authorization";
    pub const DEVICE_ID: &str = "X-Vitrina-Device";
    pub const REVISION: &str = "X-Vitrina-Revision";
    pub const IF_MATCH: &str = "If-Match";
    pub const ETAG: &str = "ETag";
    pub const CONTENT_SHA256: &str = "X-Vitrina-SHA256";
    pub const FILE_EXTENSION: &str = "X-Vitrina-Ext";
}

/// SHA-256 отпечаток DER-сертификата в hex (64 символа нижнего регистра).
pub fn fingerprint(der: &[u8]) -> String {
    hex_lower(ring::digest::digest(&ring::digest::SHA256, der).as_ref())
}

/// SHA-256 от произвольных байтов в hex нижнего регистра.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

pub fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Первые 8 hex-символов в виде `ABCD-EF12` для сверки глазами на экране.
pub fn short_fingerprint(fp: &str) -> String {
    let s: String = fp.chars().take(SHORT_FINGERPRINT_LENGTH).collect::<String>().to_uppercase();
    if s.len() == SHORT_FINGERPRINT_LENGTH {
        format!("{}-{}", &s[..4], &s[4..])
    } else {
        s
    }
}

/// Нормализует короткий отпечаток из ссылки или ввода: без дефисов и пробелов,
/// ровно 8 ASCII hex-символов в верхнем регистре.
pub fn normalize_short_fingerprint(text: &str) -> Option<String> {
    let cleaned: String = text
        .trim()
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (cleaned.len() == SHORT_FINGERPRINT_LENGTH && cleaned.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(cleaned)
}

/// Строгий UUID формы `8-4-4-4-12`, приведённый к верхнему регистру.
pub fn normalize_uuid(text: &str) -> Option<String> {
    let trimmed = text.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let is_dash = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash {
            if b != b'-' {
                return None;
            }
        } else if !b.is_ascii_hexdigit() {
            return None;
        }
    }
    Some(trimmed.to_ascii_uppercase())
}

pub fn unix_to_apple_date(unix_seconds: f64) -> f64 {
    unix_seconds - APPLE_REFERENCE_EPOCH_OFFSET
}

pub fn now_apple_date() -> f64 {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    unix_to_apple_date(unix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_fingerprints_and_uuids() {
        assert_eq!(normalize_short_fingerprint(" a1b2-c3d4 ").as_deref(), Some("A1B2C3D4"));
        assert_eq!(normalize_short_fingerprint("not-hex"), None);
        assert_eq!(normalize_short_fingerprint("A1B2C3D"), None);
        assert_eq!(short_fingerprint("a1b2c3d4e5f6"), "A1B2-C3D4");

        assert_eq!(
            normalize_uuid("5c1e3a70-0b5d-4f2c-9a61-2d7e8f904a11").as_deref(),
            Some("5C1E3A70-0B5D-4F2C-9A61-2D7E8F904A11")
        );
        assert_eq!(normalize_uuid("5c1e3a70"), None);
        assert_eq!(normalize_uuid("not-a-uuid"), None);
    }
}
