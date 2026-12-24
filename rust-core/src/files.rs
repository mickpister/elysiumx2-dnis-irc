//! Session-scoped volatile file sharing (up to 10 MB per file).
//!
//! Shared files live strictly in the Rust core's volatile RAM, scoped to the
//! live IRC session (a fresh random live-session hash generated on every core
//! start). When the daemon stops or restarts without the sole root-certificate
//! host admin saving a snapshot (or enabling Auto-Recovery), every shared file
//! is permanently lost together with the live session. Only a root-key-signed
//! container snapshot (manual Save Snapshot / Auto-Recovery) preserves them.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Hard per-file limit: 10 MiB.
pub const MAX_FILE_BYTES: usize = 10 * 1024 * 1024;
/// Per live-session total cap for all shared files held in RAM: 100 MiB.
pub const MAX_SESSION_FILE_BYTES: usize = 100 * 1024 * 1024;
/// Maximum number of shared files per live session.
pub const MAX_SESSION_FILES: usize = 1000;
pub const MAX_FILENAME_CHARS: usize = 180;

/// Metadata of a shared file (never includes the bytes).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedFileMeta {
    pub id: String,
    pub filename: String,
    pub mime_type: String,
    pub size: usize,
    pub sha256: String,
    pub uploader: String,
    pub is_host_root_admin: bool,
    pub channel: String,
    pub uploaded_at_ms: u64,
    /// Live IRC session hash this file belongs to.
    pub live_session_id: String,
}

/// A shared file as persisted inside a root-signed container snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotFile {
    #[serde(flatten)]
    pub meta: SharedFileMeta,
    pub data_base64: String,
}

/// In-RAM shared file.
#[derive(Debug, Clone)]
pub struct StoredFile {
    pub meta: SharedFileMeta,
    pub data: Vec<u8>,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn new_live_session_id() -> String {
    let mut b = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    hex::encode(b)
}

pub fn new_file_id() -> String {
    let mut b = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    hex::encode(b)
}

pub fn is_valid_file_id(id: &str) -> bool {
    id.len() == 24 && id.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Sanitize an uploaded filename: drop any directory components, control and
/// reserved characters, leading dots, and bound the length. Never empty.
pub fn sanitize_filename(raw: &str) -> String {
    let base = raw
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or("")
        .trim();
    let mut out: String = base
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\u{202e}' | '\u{202d}' | '\u{2066}'..='\u{2069}' => '_',
            c if c.is_whitespace() => ' ',
            c => c,
        })
        .collect();
    out = out.trim().trim_start_matches('.').trim().to_string();
    if out.chars().count() > MAX_FILENAME_CHARS {
        // Keep the extension when truncating.
        let ext_start = out.rfind('.').filter(|i| out.len() - i <= 16);
        let ext = ext_start.map(|i| out[i..].to_string()).unwrap_or_default();
        let keep = MAX_FILENAME_CHARS.saturating_sub(ext.chars().count());
        let stem: String = out.chars().take(keep).collect();
        out = format!("{}{}", stem, ext);
    }
    if out.is_empty() {
        "shared-file".to_string()
    } else {
        out
    }
}

/// Sanitize a MIME type to a bare `type/subtype`; anything malformed becomes
/// application/octet-stream. Downloads are always served as attachments with
/// nosniff regardless, so the stored type can never trigger inline rendering.
pub fn sanitize_mime(raw: &str) -> String {
    let t = raw.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'))
    };
    match t.split_once('/') {
        Some((a, b)) if ok(a) && ok(b) => t,
        _ => "application/octet-stream".to_string(),
    }
}

/// ASCII fallback filename for Content-Disposition plus RFC 5987 UTF-8 form.
pub fn content_disposition_attachment(filename: &str) -> String {
    let ascii: String = filename
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') { c } else { '_' })
        .collect();
    let ascii = if ascii.trim().is_empty() { "shared-file".to_string() } else { ascii };
    let mut pct = String::new();
    for b in filename.as_bytes() {
        let c = *b;
        if c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_') {
            pct.push(c as char);
        } else {
            pct.push_str(&format!("%{:02X}", c));
        }
    }
    format!("attachment; filename=\"{}\"; filename*=UTF-8''{}", ascii, pct)
}

pub fn encode_base64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn decode_base64(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(s.as_bytes())
        .map_err(|e| format!("invalid base64 file data: {}", e))
}

/// Verify snapshot files fail-closed: ids well-formed and unique, size within
/// the per-file limit, total within the session cap, and SHA-256 integrity.
pub fn restore_snapshot_files(files: &[SnapshotFile]) -> Result<Vec<StoredFile>, String> {
    if files.len() > MAX_SESSION_FILES {
        return Err("snapshot contains too many shared files".to_string());
    }
    let mut out = Vec::with_capacity(files.len());
    let mut seen = std::collections::BTreeSet::new();
    let mut total = 0usize;
    for f in files {
        if !is_valid_file_id(&f.meta.id) || !seen.insert(f.meta.id.clone()) {
            return Err(format!("snapshot shared file id invalid or duplicated: {}", f.meta.id));
        }
        let data = decode_base64(&f.data_base64)?;
        if data.len() != f.meta.size {
            return Err(format!("snapshot shared file {} size mismatch", f.meta.id));
        }
        if data.len() > MAX_FILE_BYTES {
            return Err(format!("snapshot shared file {} exceeds the 10 MB limit", f.meta.id));
        }
        if sha256_hex(&data) != f.meta.sha256.to_lowercase() {
            return Err(format!("snapshot shared file {} SHA-256 integrity check failed (tampered)", f.meta.id));
        }
        total += data.len();
        if total > MAX_SESSION_FILE_BYTES {
            return Err("snapshot shared files exceed the 100 MB session cap".to_string());
        }
        out.push(StoredFile { meta: f.meta.clone(), data });
    }
    Ok(out)
}

pub fn to_snapshot_files(files: &[StoredFile]) -> Vec<SnapshotFile> {
    files
        .iter()
        .map(|f| SnapshotFile { meta: f.meta.clone(), data_base64: encode_base64(&f.data) })
        .collect()
}
