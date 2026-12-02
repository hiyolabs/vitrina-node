//! Конфигурация локального узла (`<data>/config.json`).

use serde::{Deserialize, Serialize};
use std::path::Path;

fn default_node_name() -> String {
    "Узел Витрина".into()
}
fn default_port() -> u16 {
    vitrina_link::DEFAULT_PORT
}
fn default_bind() -> String {
    "0.0.0.0".into()
}
fn default_idle_delay_seconds() -> u32 {
    vitrina_link::ORDER_BOARD_DEFAULT_IDLE_DELAY_SECONDS
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeConfig {
    #[serde(default = "default_node_name")]
    pub node_name: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default)]
    pub bufet_point_id: Option<i64>,
    #[serde(default = "default_idle_delay_seconds")]
    pub idle_delay_seconds: u32,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            node_name: default_node_name(),
            port: default_port(),
            bind: default_bind(),
            bufet_point_id: None,
            idle_delay_seconds: default_idle_delay_seconds(),
        }
    }
}

impl NodeConfig {
    pub fn load_or_default(dir: &Path) -> Self {
        let path = dir.join("config.json");
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        use std::io::Write;
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("Не удалось создать каталог конфига: {e}"))?;
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Ошибка сериализации конфига: {e}"))?;
        let tmp = dir.join("config.json.tmp");
        let dst = dir.join("config.json");
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .map_err(|e| format!("Не удалось записать конфиг: {e}"))?;
        file.write_all(json.as_bytes())
            .map_err(|e| format!("Ошибка записи конфига: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("Ошибка синхронизации конфига: {e}"))?;
        std::fs::rename(&tmp, &dst)
            .map_err(|e| format!("Не удалось сохранить конфиг: {e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trip() {
        let dir = std::env::temp_dir().join(format!("vitrina-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let def = NodeConfig::load_or_default(&dir);
        assert_eq!(def.port, 47820);
        assert_eq!(def.idle_delay_seconds, 15);

        let custom = NodeConfig {
            node_name: "Витрина Зал".into(),
            port: 47900,
            bind: "127.0.0.1".into(),
            bufet_point_id: Some(48679),
            idle_delay_seconds: 20,
        };
        custom.save(&dir).unwrap();
        assert_eq!(NodeConfig::load_or_default(&dir), custom);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
