//! Хранилище узла на диске (`paired.json`, `manifest/`, `media/`, `revisions.json`, `journal.jsonl`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};
use vitrina_link::proto::{ClientRole, ManifestKind};

pub const MAX_MEDIA_BYTES: u64 = 500 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Paired {
    pub device: String,
    pub name: String,
    pub role: ClientRole,
    pub token_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_screen_id: Option<String>,
}

pub struct MediaContent {
    pub reader: Box<dyn Read + Send>,
    pub len: u64,
    pub ext: String,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaPutResult {
    pub sha256: String,
    pub byte_count: u64,
}

#[derive(Debug)]
pub enum MediaPutError {
    InvalidExt,
    TooLarge,
    HashMismatch,
    Io(io::Error),
}

impl From<io::Error> for MediaPutError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

pub trait Store: Send + Sync {
    fn load_paired(&self) -> Vec<Paired>;
    fn save_paired(&self, all: &[Paired]) -> bool;
    fn journal(&self, line: &str);

    fn load_manifest(&self) -> io::Result<BTreeMap<(ManifestKind, String), (u64, Value)>>;
    fn save_record(&self, kind: ManifestKind, id: &str, revision: u64, value: &Value) -> io::Result<()>;
    fn remove_record(&self, kind: ManifestKind, id: &str) -> io::Result<()>;

    fn put_media(
        &self,
        id: &str,
        ext: &str,
        expected_sha256: Option<&str>,
        reader: &mut dyn Read,
    ) -> Result<MediaPutResult, MediaPutError>;
    fn open_media(&self, id: &str) -> io::Result<Option<MediaContent>>;
    fn delete_media(&self, id: &str) -> io::Result<bool>;
    fn collect_media_garbage(&self, keep: &BTreeSet<String>, grace: Duration) -> io::Result<usize>;
}

/// Нормализует расширение медиафайла (только ASCII буквы и цифры, 1..=12 символов, без точек и слешей).
pub fn sanitize_ext(ext: &str) -> Option<String> {
    let trimmed = ext.trim().trim_start_matches('.');
    if trimmed.is_empty() || trimmed.len() > 12 {
        return None;
    }
    if !trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

pub fn record_key(kind: ManifestKind, id: &str) -> String {
    format!("{}-{id}", kind.as_str())
}

pub fn parse_record_filename(name: &str) -> Option<(ManifestKind, String)> {
    let stem = name.strip_suffix(".json")?;
    let (kind_raw, uuid_raw) = stem.split_once('-')?;
    let kind = ManifestKind::parse(kind_raw)?;
    let uuid = vitrina_link::normalize_uuid(uuid_raw)?;
    Some((kind, uuid))
}

/// Собирает идентификаторы медиафайлов, на которые ссылаются все плейлисты в манифесте
/// (текущие слайды `content.media._0.assetID`, legacy `content.image._0.assetID` и `previousMedia.assetID`).
pub fn referenced_asset_ids(manifest: &BTreeMap<(ManifestKind, String), (u64, Value)>) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for ((kind, _), (_, value)) in manifest {
        if *kind != ManifestKind::Playlist {
            continue;
        }
        let Some(slides) = value.get("slides").and_then(Value::as_array) else {
            continue;
        };
        for slide in slides {
            if let Some(asset_id) = slide
                .get("content")
                .and_then(|c| c.get("media").or_else(|| c.get("image")))
                .and_then(|m| m.get("_0"))
                .and_then(|r| r.get("assetID"))
                .and_then(Value::as_str)
                .and_then(vitrina_link::normalize_uuid)
            {
                ids.insert(asset_id);
            }
            if let Some(prev_id) = slide
                .get("previousMedia")
                .and_then(|p| p.get("assetID"))
                .and_then(Value::as_str)
                .and_then(vitrina_link::normalize_uuid)
            {
                ids.insert(prev_id);
            }
        }
    }
    ids
}

/// Атомарная проверка правил конфликта записи `Screen` и `Status` по `contract/fixtures/conflicts.json`.
/// Возвращает `true`, если входящая запись должна перезаписать существующую.
pub fn incoming_wins_conflict(kind: ManifestKind, existing: &Value, incoming: &Value) -> bool {
    match kind {
        ManifestKind::Screen => {
            let server_paired = existing.get("pairingState").and_then(Value::as_str) == Some("paired");
            let incoming_pending = incoming.get("pairingState").and_then(Value::as_str) == Some("pending");
            !(server_paired && incoming_pending)
        }
        ManifestKind::Status => {
            let server_ts = existing.get("updatedAt").and_then(Value::as_f64);
            let incoming_ts = incoming.get("updatedAt").and_then(Value::as_f64);
            match (server_ts, incoming_ts) {
                (Some(s), Some(i)) => i > s,
                (Some(_), None) => false,
                _ => true,
            }
        }
        _ => true,
    }
}

pub struct DirStore(pub PathBuf);

impl DirStore {
    fn manifest_dir(&self) -> PathBuf {
        self.0.join("manifest")
    }

    fn media_dir(&self) -> PathBuf {
        self.0.join("media")
    }

    fn open_private(&self, path: &Path, append: bool) -> io::Result<fs::File> {
        let mut o = fs::OpenOptions::new();
        o.write(true).create(true);
        if append {
            o.append(true);
        } else {
            o.truncate(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        o.open(path)
    }

    fn write_atomic_bytes(&self, dst: &Path, bytes: &[u8], private: bool) -> io::Result<()> {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = dst.with_extension("tmp");
        let mut file = if private {
            self.open_private(&tmp, false)?
        } else {
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?
        };
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, dst)
    }

    fn load_revisions(&self) -> BTreeMap<String, u64> {
        let Ok(raw) = fs::read_to_string(self.0.join("revisions.json")) else {
            return BTreeMap::new();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    fn save_revisions(&self, revisions: &BTreeMap<String, u64>) -> io::Result<()> {
        let bytes = serde_json::to_vec(revisions)?;
        self.write_atomic_bytes(&self.0.join("revisions.json"), &bytes, false)
    }

    fn find_media_path(&self, id: &str) -> io::Result<Option<(PathBuf, String)>> {
        let dir = self.media_dir();
        if !dir.exists() {
            return Ok(None);
        }
        let prefix = format!("{id}.");
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else { continue };
            if let Some(ext) = name.strip_prefix(&prefix)
                && !ext.ends_with(".tmp")
                && sanitize_ext(ext).is_some()
            {
                return Ok(Some((entry.path(), ext.to_owned())));
            }
        }
        Ok(None)
    }
}

impl Store for DirStore {
    fn load_paired(&self) -> Vec<Paired> {
        let Ok(s) = fs::read_to_string(self.0.join("paired.json")) else {
            return Vec::new();
        };
        serde_json::from_str(&s).unwrap_or_default()
    }

    fn save_paired(&self, all: &[Paired]) -> bool {
        let Ok(bytes) = serde_json::to_vec_pretty(all) else {
            return false;
        };
        self.write_atomic_bytes(&self.0.join("paired.json"), &bytes, true).is_ok()
    }

    fn journal(&self, line: &str) {
        if let Ok(mut f) = self.open_private(&self.0.join("journal.jsonl"), true) {
            let _ = writeln!(f, "{line}");
        }
    }

    fn load_manifest(&self) -> io::Result<BTreeMap<(ManifestKind, String), (u64, Value)>> {
        let dir = self.manifest_dir();
        fs::create_dir_all(&dir)?;
        let revisions = self.load_revisions();
        let mut out = BTreeMap::new();
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some((kind, id)) = parse_record_filename(name) else {
                continue;
            };
            let raw = fs::read(&path)?;
            let Ok(value) = serde_json::from_slice::<Value>(&raw) else {
                continue;
            };
            let rev = revisions.get(&record_key(kind, &id)).copied().unwrap_or(1);
            out.insert((kind, id), (rev, value));
        }
        Ok(out)
    }

    fn save_record(&self, kind: ManifestKind, id: &str, revision: u64, value: &Value) -> io::Result<()> {
        let path = self.manifest_dir().join(format!("{}.json", record_key(kind, id)));
        let bytes = serde_json::to_vec(value)?;
        self.write_atomic_bytes(&path, &bytes, false)?;
        let mut revisions = self.load_revisions();
        revisions.insert(record_key(kind, id), revision);
        self.save_revisions(&revisions)
    }

    fn remove_record(&self, kind: ManifestKind, id: &str) -> io::Result<()> {
        let path = self.manifest_dir().join(format!("{}.json", record_key(kind, id)));
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut revisions = self.load_revisions();
        if revisions.remove(&record_key(kind, id)).is_some() {
            self.save_revisions(&revisions)?;
        }
        Ok(())
    }

    fn put_media(
        &self,
        id: &str,
        ext: &str,
        expected_sha256: Option<&str>,
        reader: &mut dyn Read,
    ) -> Result<MediaPutResult, MediaPutError> {
        let ext = sanitize_ext(ext).ok_or(MediaPutError::InvalidExt)?;
        let dir = self.media_dir();
        fs::create_dir_all(&dir)?;

        let tmp = dir.join(format!("{id}.{ext}.tmp"));
        let dst = dir.join(format!("{id}.{ext}"));

        let result = (|| -> Result<MediaPutResult, MediaPutError> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
            let mut buf = [0u8; 64 * 1024];
            let mut total: u64 = 0;
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                if total > MAX_MEDIA_BYTES {
                    return Err(MediaPutError::TooLarge);
                }
                ctx.update(&buf[..n]);
                file.write_all(&buf[..n])?;
            }
            file.sync_all()?;
            let digest = vitrina_link::hex_lower(ctx.finish().as_ref());
            if let Some(expected) = expected_sha256
                && !expected.trim().eq_ignore_ascii_case(&digest)
            {
                return Err(MediaPutError::HashMismatch);
            }
            Ok(MediaPutResult { sha256: digest, byte_count: total })
        })();

        let put = match result {
            Ok(p) => p,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };

        // Удаляем старый файл этого UUID, если расширение изменилось.
        if let Some((old_path, _)) = self.find_media_path(id)?
            && old_path != dst
        {
            let _ = fs::remove_file(old_path);
        }
        fs::rename(&tmp, &dst)?;
        Ok(put)
    }

    fn open_media(&self, id: &str) -> io::Result<Option<MediaContent>> {
        let Some((path, ext)) = self.find_media_path(id)? else {
            return Ok(None);
        };
        let mut file = fs::File::open(&path)?;
        let len = file.metadata()?.len();
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            ctx.update(&buf[..n]);
        }
        let sha256 = vitrina_link::hex_lower(ctx.finish().as_ref());
        use std::io::Seek;
        file.seek(io::SeekFrom::Start(0))?;
        Ok(Some(MediaContent {
            reader: Box::new(file),
            len,
            ext,
            sha256,
        }))
    }

    fn delete_media(&self, id: &str) -> io::Result<bool> {
        let Some((path, _)) = self.find_media_path(id)? else {
            return Ok(false);
        };
        fs::remove_file(path)?;
        Ok(true)
    }

    fn collect_media_garbage(&self, keep: &BTreeSet<String>, grace: Duration) -> io::Result<usize> {
        let dir = self.media_dir();
        if !dir.exists() {
            return Ok(0);
        }
        let now = SystemTime::now();
        let mut removed = 0;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.ends_with(".tmp") {
                continue;
            }
            let Some((stem, _ext)) = name.split_once('.') else {
                continue;
            };
            let Some(uuid) = vitrina_link::normalize_uuid(stem) else {
                continue;
            };
            if keep.contains(&uuid) {
                continue;
            }
            if !grace.is_zero()
                && let Ok(meta) = entry.metadata()
                && let Ok(modified) = meta.modified()
                && now.duration_since(modified).unwrap_or_default() < grace
            {
                continue;
            }
            if fs::remove_file(path).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

#[derive(Default)]
struct MemoryData {
    paired: Vec<Paired>,
    journal: Vec<String>,
    manifest: BTreeMap<(ManifestKind, String), (u64, Value)>,
    media: BTreeMap<String, (String, Vec<u8>, String, SystemTime)>,
}

/// Хранилище в памяти для лёгких тестов.
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<MemoryData>,
}

impl Store for MemoryStore {
    fn load_paired(&self) -> Vec<Paired> {
        self.inner.lock().unwrap().paired.clone()
    }

    fn save_paired(&self, all: &[Paired]) -> bool {
        self.inner.lock().unwrap().paired = all.to_vec();
        true
    }

    fn journal(&self, line: &str) {
        self.inner.lock().unwrap().journal.push(line.to_owned());
    }

    fn load_manifest(&self) -> io::Result<BTreeMap<(ManifestKind, String), (u64, Value)>> {
        Ok(self.inner.lock().unwrap().manifest.clone())
    }

    fn save_record(&self, kind: ManifestKind, id: &str, revision: u64, value: &Value) -> io::Result<()> {
        self.inner
            .lock()
            .unwrap()
            .manifest
            .insert((kind, id.to_owned()), (revision, value.clone()));
        Ok(())
    }

    fn remove_record(&self, kind: ManifestKind, id: &str) -> io::Result<()> {
        self.inner.lock().unwrap().manifest.remove(&(kind, id.to_owned()));
        Ok(())
    }

    fn put_media(
        &self,
        id: &str,
        ext: &str,
        expected_sha256: Option<&str>,
        reader: &mut dyn Read,
    ) -> Result<MediaPutResult, MediaPutError> {
        let ext = sanitize_ext(ext).ok_or(MediaPutError::InvalidExt)?;
        let mut bytes = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if (bytes.len() + n) as u64 > MAX_MEDIA_BYTES {
                return Err(MediaPutError::TooLarge);
            }
            bytes.extend_from_slice(&buf[..n]);
        }
        let sha256 = vitrina_link::sha256_hex(&bytes);
        if let Some(expected) = expected_sha256
            && !expected.trim().eq_ignore_ascii_case(&sha256)
        {
            return Err(MediaPutError::HashMismatch);
        }
        let byte_count = bytes.len() as u64;
        self.inner
            .lock()
            .unwrap()
            .media
            .insert(id.to_owned(), (ext, bytes, sha256.clone(), SystemTime::now()));
        Ok(MediaPutResult { sha256, byte_count })
    }

    fn open_media(&self, id: &str) -> io::Result<Option<MediaContent>> {
        let guard = self.inner.lock().unwrap();
        let Some((ext, bytes, sha256, _)) = guard.media.get(id) else {
            return Ok(None);
        };
        Ok(Some(MediaContent {
            len: bytes.len() as u64,
            ext: ext.clone(),
            sha256: sha256.clone(),
            reader: Box::new(Cursor::new(bytes.clone())),
        }))
    }

    fn delete_media(&self, id: &str) -> io::Result<bool> {
        Ok(self.inner.lock().unwrap().media.remove(id).is_some())
    }

    fn collect_media_garbage(&self, keep: &BTreeSet<String>, grace: Duration) -> io::Result<usize> {
        let now = SystemTime::now();
        let mut guard = self.inner.lock().unwrap();
        let before = guard.media.len();
        guard.media.retain(|id, (_, _, _, created)| {
            keep.contains(id) || (!grace.is_zero() && now.duration_since(*created).unwrap_or_default() < grace)
        });
        Ok(before - guard.media.len())
    }
}

pub fn json_invalid_ext_error() -> Value {
    json!({ "error": "Недопустимое расширение файла." })
}
