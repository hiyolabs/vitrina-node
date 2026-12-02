//! Сообщения протокола локального узла `vitrina-node`: JSON поверх WSS `/ws` и модели табло Bufet One.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

pub const MAX_WS_FRAME: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientRole {
    Panel,
    Player,
}

impl ClientRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Panel => "panel",
            Self::Player => "player",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "panel" => Some(Self::Panel),
            "player" => Some(Self::Player),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ManifestKind {
    Screen,
    Playlist,
    Asset,
    Group,
    Status,
}

impl ManifestKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Screen => "screen",
            Self::Playlist => "playlist",
            Self::Asset => "asset",
            Self::Group => "group",
            Self::Status => "status",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "screen" => Some(Self::Screen),
            "playlist" => Some(Self::Playlist),
            "asset" => Some(Self::Asset),
            "group" => Some(Self::Group),
            "status" => Some(Self::Status),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GuestBoardState {
    Active,
    Idle,
}

impl<'de> Deserialize<'de> for GuestBoardState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(match raw.as_str() {
            "active" => Self::Active,
            _ => Self::Idle,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBoardOrder {
    pub number: String,
    #[serde(rename = "pickupSlot", skip_serializing_if = "Option::is_none")]
    pub pickup_slot: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GuestBoardSnapshot {
    #[serde(rename = "pointID")]
    pub point_id: i64,
    pub revision: u64,
    #[serde(rename = "updatedAt")]
    pub updated_at: f64,
    pub state: GuestBoardState,
    #[serde(rename = "sourceConnected")]
    pub source_connected: bool,
    #[serde(default)]
    pub cooking: Vec<GuestBoardOrder>,
    #[serde(default)]
    pub ready: Vec<GuestBoardOrder>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum WsToNode {
    Pair {
        code: String,
        device: String,
        name: String,
        role: ClientRole,
    },
    RequestPair {
        device: String,
        name: String,
        role: ClientRole,
        tag: String,
    },
    Hello {
        device: String,
        token: String,
        subscribe_points: Vec<i64>,
    },
    Ping,
}

#[derive(Debug, Clone, PartialEq)]
pub enum WsFromNode {
    Paired {
        token: String,
        role: ClientRole,
    },
    Welcome {
        revision: u64,
        node_name: String,
        bufet_connected: bool,
    },
    Refused {
        message: String,
    },
    ManifestChanged {
        kind: ManifestKind,
        id: String,
        revision: u64,
        deleted: bool,
    },
    StatusChanged {
        screen_id: String,
        revision: u64,
    },
    OrderBoardChanged {
        snapshot: GuestBoardSnapshot,
    },
    Pong,
}

fn text(v: &Value, k: &str) -> Option<String> {
    v.get(k)?.as_str().map(str::to_owned)
}

fn bounded(s: String, max: usize) -> Option<String> {
    (!s.is_empty() && s.len() <= max).then_some(s)
}

impl WsToNode {
    pub fn encode(&self) -> String {
        match self {
            Self::Pair { code, device, name, role } => json!({
                "t": "pair",
                "code": code,
                "device": device,
                "name": name,
                "role": role,
            }),
            Self::RequestPair { device, name, role, tag } => json!({
                "t": "request_pair",
                "device": device,
                "name": name,
                "role": role,
                "tag": tag,
            }),
            Self::Hello { device, token, subscribe_points } => json!({
                "t": "hello",
                "device": device,
                "token": token,
                "subscribePoints": subscribe_points,
            }),
            Self::Ping => json!({ "t": "ping" }),
        }
        .to_string()
    }

    pub fn decode(s: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(s).ok()?;
        Some(match v.get("t")?.as_str()? {
            "pair" => Self::Pair {
                code: bounded(text(&v, "code")?, 16)?,
                device: bounded(text(&v, "device")?, 64)?,
                name: bounded(text(&v, "name")?, 64)?,
                role: ClientRole::parse(v.get("role")?.as_str()?)?,
            },
            "request_pair" => Self::RequestPair {
                device: bounded(text(&v, "device")?, 64)?,
                name: bounded(text(&v, "name")?, 64)?,
                role: ClientRole::parse(v.get("role")?.as_str()?)?,
                tag: text(&v, "tag")
                    .filter(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_hexdigit()))?,
            },
            "hello" => {
                let subscribe_points = match v.get("subscribePoints") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(arr) => arr
                        .as_array()?
                        .iter()
                        .map(|x| x.as_i64().filter(|p| *p > 0))
                        .collect::<Option<Vec<_>>>()?,
                };
                Self::Hello {
                    device: bounded(text(&v, "device")?, 64)?,
                    token: bounded(text(&v, "token")?, 128)?,
                    subscribe_points,
                }
            }
            "ping" => Self::Ping,
            _ => return None,
        })
    }
}

impl WsFromNode {
    pub fn encode(&self) -> String {
        match self {
            Self::Paired { token, role } => json!({
                "t": "paired",
                "token": token,
                "role": role,
            }),
            Self::Welcome { revision, node_name, bufet_connected } => json!({
                "t": "welcome",
                "revision": revision,
                "nodeName": node_name,
                "bufetConnected": bufet_connected,
            }),
            Self::Refused { message } => json!({
                "t": "refused",
                "message": message,
            }),
            Self::ManifestChanged { kind, id, revision, deleted } => json!({
                "t": "manifest_changed",
                "kind": kind.as_str(),
                "id": id,
                "revision": revision,
                "deleted": deleted,
            }),
            Self::StatusChanged { screen_id, revision } => json!({
                "t": "status_changed",
                "screenID": screen_id,
                "revision": revision,
            }),
            Self::OrderBoardChanged { snapshot } => json!({
                "t": "order_board_changed",
                "snapshot": snapshot,
            }),
            Self::Pong => json!({ "t": "pong" }),
        }
        .to_string()
    }

    pub fn decode(s: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(s).ok()?;
        Some(match v.get("t")?.as_str()? {
            "paired" => Self::Paired {
                token: bounded(text(&v, "token")?, 128)?,
                role: ClientRole::parse(v.get("role")?.as_str()?)?,
            },
            "welcome" => Self::Welcome {
                revision: v.get("revision")?.as_u64()?,
                node_name: text(&v, "nodeName")?,
                bufet_connected: v.get("bufetConnected")?.as_bool()?,
            },
            "refused" => Self::Refused {
                message: text(&v, "message").unwrap_or_default(),
            },
            "manifest_changed" => Self::ManifestChanged {
                kind: ManifestKind::parse(v.get("kind")?.as_str()?)?,
                id: crate::normalize_uuid(&text(&v, "id")?)?,
                revision: v.get("revision")?.as_u64()?,
                deleted: v.get("deleted")?.as_bool()?,
            },
            "status_changed" => Self::StatusChanged {
                screen_id: crate::normalize_uuid(&text(&v, "screenID")?)?,
                revision: v.get("revision")?.as_u64()?,
            },
            "order_board_changed" => Self::OrderBoardChanged {
                snapshot: serde_json::from_value(v.get("snapshot")?.clone()).ok()?,
            },
            "pong" => Self::Pong,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_messages_round_trip() {
        let id = "5C1E3A70-0B5D-4F2C-9A61-2D7E8F904A11".to_string();
        for msg in [
            WsToNode::Pair {
                code: "123456".into(),
                device: "dev-1".into(),
                name: "iPhone".into(),
                role: ClientRole::Panel,
            },
            WsToNode::RequestPair {
                device: "tv-1".into(),
                name: "Apple TV".into(),
                role: ClientRole::Player,
                tag: "a1b2c3d4".into(),
            },
            WsToNode::Hello {
                device: "tv-1".into(),
                token: "secret".into(),
                subscribe_points: vec![48679],
            },
            WsToNode::Ping,
        ] {
            assert_eq!(WsToNode::decode(&msg.encode()), Some(msg));
        }

        let board = GuestBoardSnapshot {
            point_id: 48679,
            revision: 42,
            updated_at: 812_971_800.25,
            state: GuestBoardState::Active,
            source_connected: true,
            cooking: vec![GuestBoardOrder { number: "102".into(), pickup_slot: None }],
            ready: vec![GuestBoardOrder { number: "101".into(), pickup_slot: Some("A2".into()) }],
        };
        for msg in [
            WsFromNode::Paired { token: "secret".into(), role: ClientRole::Panel },
            WsFromNode::Welcome { revision: 7, node_name: "Буфет".into(), bufet_connected: true },
            WsFromNode::Refused { message: "нет".into() },
            WsFromNode::ManifestChanged { kind: ManifestKind::Playlist, id: id.clone(), revision: 5, deleted: false },
            WsFromNode::StatusChanged { screen_id: id, revision: 6 },
            WsFromNode::OrderBoardChanged { snapshot: board },
            WsFromNode::Pong,
        ] {
            assert_eq!(WsFromNode::decode(&msg.encode()), Some(msg));
        }
    }

    #[test]
    fn invalid_ws_messages_are_dropped() {
        for bad in [
            "",
            "[]",
            r#"{"t":"unknown"}"#,
            r#"{"t":"pair","code":"","device":"d","name":"n","role":"panel"}"#,
            r#"{"t":"pair","code":"123","device":"d","name":"n","role":"admin"}"#,
            r#"{"t":"request_pair","device":"d","name":"n","role":"player","tag":"xyz"}"#,
            r#"{"t":"hello","device":"d","token":"t","subscribePoints":[0]}"#,
        ] {
            assert_eq!(WsToNode::decode(bad), None, "{bad}");
        }
    }
}
