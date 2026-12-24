//! Host-admin Chat History & Recovery: root-key-signed container snapshots.
//!
//! By default the IRC daemon is volatile: chat history lives only in memory and is
//! lost on restart or an intermittent connection drop. When the sole
//! root-certificate host admin turns Auto-Recovery ON, the engine atomically
//! writes a root-key-signed "chat-snapshot.json" into the container data dir on
//! every state change, and verifies + reloads it on startup. The Auto-Recovery
//! preference itself is kept in a separate root-key-signed "chat-recovery.json".

use crate::engine::{Channel, ChatMessage, EngineError};
use crate::identity::{now_ms, verify_ed25519_signature, verify_root_certificate, HostIdentity, RootCertificate};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const SNAPSHOT_FILE: &str = "chat-snapshot.json";
pub const RECOVERY_SETTINGS_FILE: &str = "chat-recovery.json";
pub const SNAPSHOT_FORMAT: &str = "elysiumx2-dnis-irc-chat-snapshot";
pub const RECOVERY_SETTINGS_FORMAT: &str = "elysiumx2-dnis-irc-chat-recovery-settings";
pub const SNAPSHOT_VERSION: u32 = 1;

/// Persisted chat state: channels with messages, speakers, timestamps, reactions,
/// plus host moderation lists so recovery restores the exact chat state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotState {
    pub channels: BTreeMap<String, Channel>,
    pub banned_nicks: BTreeSet<String>,
    pub muted_nicks: BTreeSet<String>,
    pub message_seq: u64,
    /// Session-shared files (volatile RAM) preserved by the sole host's save.
    /// Omitted when empty so snapshots without files serialize exactly as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<crate::files::SnapshotFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedChatSnapshot {
    pub format: String,
    pub version: u32,
    pub host_address: String,
    pub host_certificate: RootCertificate,
    pub saved_at_ms: u64,
    /// "manual" or "auto".
    pub trigger: String,
    pub channel_count: usize,
    pub message_count: usize,
    pub state: SnapshotState,
    pub signer_pubkey_hex: String,
    pub payload_sha3_256: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRecoverySettings {
    pub format: String,
    pub version: u32,
    pub host_address: String,
    pub auto_recovery: bool,
    pub updated_at_ms: u64,
    pub signer_pubkey_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoveryStatus {
    pub auto_recovery: bool,
    pub mode: String,
    pub data_dir: Option<String>,
    pub snapshot_path: Option<String>,
    pub snapshot_exists: bool,
    pub snapshot_saved_at_ms: Option<u64>,
    pub snapshot_trigger: Option<String>,
    pub restored_from_snapshot: bool,
    pub restored_message_count: usize,
    pub last_snapshot_error: Option<String>,
    pub startup_recovery_error: Option<String>,
    pub channel_count: usize,
    pub message_count: usize,
    /// True when Auto-Recovery is OFF and a valid root-signed snapshot exists on
    /// disk that has not been loaded into volatile RAM (host may restore it).
    pub saved_snapshot_available: bool,
    #[serde(rename = "savedSnapshotAvailable")]
    pub saved_snapshot_available_camel: bool,
    pub saved_snapshot_valid: bool,
    pub saved_snapshot_message_count: usize,
    pub saved_snapshot_invalid_reason: Option<String>,
    pub sole_admin_policy: String,
}

#[derive(Debug, Serialize)]
pub struct ChatExport {
    pub format: String,
    pub filename: String,
    pub content_type: String,
    pub content: String,
    pub channel_count: usize,
    pub message_count: usize,
}

pub fn snapshot_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SNAPSHOT_FILE)
}

pub fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join(RECOVERY_SETTINGS_FILE)
}

fn sha3_hex(bytes: &[u8]) -> String {
    let mut h = Sha3_256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn canonical_snapshot_payload(
    host_address: &str,
    saved_at_ms: u64,
    trigger: &str,
    signer_pubkey_hex: &str,
    state_json: &str,
) -> Vec<u8> {
    format!(
        "ELYSIUM-IRC-CHAT-SNAPSHOT|v{}|{}|{}|{}|{}|{}",
        SNAPSHOT_VERSION,
        host_address,
        saved_at_ms,
        trigger,
        signer_pubkey_hex.to_lowercase(),
        sha3_hex(state_json.as_bytes())
    )
    .into_bytes()
}

fn canonical_settings_payload(
    host_address: &str,
    auto_recovery: bool,
    updated_at_ms: u64,
    signer_pubkey_hex: &str,
) -> Vec<u8> {
    format!(
        "ELYSIUM-IRC-CHAT-RECOVERY|v{}|{}|{}|{}|{}",
        SNAPSHOT_VERSION,
        host_address,
        if auto_recovery { "on" } else { "off" },
        updated_at_ms,
        signer_pubkey_hex.to_lowercase()
    )
    .into_bytes()
}

/// Atomically write "contents" to "path": write + fsync a temp file in the same
/// directory, then rename it over the destination.
pub fn atomic_write(path: &Path, contents: &[u8]) -> Result<(), String> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir).map_err(|e| format!("Failed to create {}: {}", dir.display(), e))?;
    let tmp = dir.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("snapshot"),
        std::process::id(),
        rand::random::<u32>()
    ));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        f.write_all(contents)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed to atomically write {}: {}", path.display(), e));
    }
    Ok(())
}

pub fn build_signed_snapshot(
    identity: &HostIdentity,
    state: SnapshotState,
    trigger: &str,
) -> Result<SignedChatSnapshot, String> {
    let state_json =
        serde_json::to_string(&state).map_err(|e| format!("Failed to serialize chat state: {}", e))?;
    let saved_at_ms = now_ms();
    let signer_pubkey_hex = hex::encode(identity.public_key_bytes());
    let payload = canonical_snapshot_payload(
        &identity.certificate.address,
        saved_at_ms,
        trigger,
        &signer_pubkey_hex,
        &state_json,
    );
    let signature_hex = identity.sign_bytes(&payload);
    let message_count = state.channels.values().map(|c| c.messages.len()).sum();
    Ok(SignedChatSnapshot {
        format: SNAPSHOT_FORMAT.to_string(),
        version: SNAPSHOT_VERSION,
        host_address: identity.certificate.address.clone(),
        host_certificate: identity.certificate.clone(),
        saved_at_ms,
        trigger: trigger.to_string(),
        channel_count: state.channels.len(),
        message_count,
        state,
        signer_pubkey_hex,
        payload_sha3_256: sha3_hex(&payload),
        signature_hex,
    })
}

/// Verify a snapshot fail-closed: format/version, root certificate validity and
/// binding to this host, signer == this host's root key, payload digest, and the
/// Ed25519 root signature over the canonical payload.
pub fn verify_signed_snapshot(
    snap: &SignedChatSnapshot,
    host_pubkey: &[u8; 32],
    host_address: &str,
) -> Result<(), String> {
    if snap.format != SNAPSHOT_FORMAT || snap.version != SNAPSHOT_VERSION {
        return Err("Unsupported chat snapshot format or version".to_string());
    }
    if snap.host_address != host_address {
        return Err("Chat snapshot belongs to a different elysium-irc:// host address".to_string());
    }
    verify_root_certificate(&snap.host_certificate)
        .map_err(|e| format!("Chat snapshot root certificate invalid: {}", e))?;
    if snap.host_certificate.address != host_address {
        return Err("Chat snapshot root certificate address mismatch".to_string());
    }
    let expected = hex::encode(host_pubkey);
    if snap.signer_pubkey_hex.to_lowercase() != expected
        || snap.host_certificate.public_key_hex.to_lowercase() != expected
    {
        return Err("Chat snapshot was not signed by the sole root-certificate host".to_string());
    }
    let state_json = serde_json::to_string(&snap.state)
        .map_err(|e| format!("Failed to re-serialize chat snapshot state: {}", e))?;
    let payload = canonical_snapshot_payload(
        &snap.host_address,
        snap.saved_at_ms,
        &snap.trigger,
        &snap.signer_pubkey_hex,
        &state_json,
    );
    if snap.payload_sha3_256.to_lowercase() != sha3_hex(&payload) {
        return Err("Chat snapshot payload digest mismatch (tampered)".to_string());
    }
    verify_ed25519_signature(host_pubkey, &payload, &snap.signature_hex)
        .map_err(|e| format!("Chat snapshot signature rejected: {}", e))?;
    crate::files::restore_snapshot_files(&snap.state.files)
        .map_err(|e| format!("Chat snapshot shared files rejected: {}", e))?;
    Ok(())
}

pub fn read_and_verify_snapshot(
    path: &Path,
    host_pubkey: &[u8; 32],
    host_address: &str,
) -> Result<SignedChatSnapshot, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
    let snap: SignedChatSnapshot = serde_json::from_str(&raw)
        .map_err(|e| format!("Failed to parse chat snapshot: {}", e))?;
    verify_signed_snapshot(&snap, host_pubkey, host_address)?;
    Ok(snap)
}

pub fn write_signed_snapshot(path: &Path, snap: &SignedChatSnapshot) -> Result<(), String> {
    let json = serde_json::to_string_pretty(snap)
        .map_err(|e| format!("Failed to serialize chat snapshot: {}", e))?;
    atomic_write(path, json.as_bytes())
}

pub fn write_signed_settings(
    path: &Path,
    identity: &HostIdentity,
    auto_recovery: bool,
) -> Result<(), String> {
    let updated_at_ms = now_ms();
    let signer_pubkey_hex = hex::encode(identity.public_key_bytes());
    let payload = canonical_settings_payload(
        &identity.certificate.address,
        auto_recovery,
        updated_at_ms,
        &signer_pubkey_hex,
    );
    let settings = SignedRecoverySettings {
        format: RECOVERY_SETTINGS_FORMAT.to_string(),
        version: SNAPSHOT_VERSION,
        host_address: identity.certificate.address.clone(),
        auto_recovery,
        updated_at_ms,
        signer_pubkey_hex,
        signature_hex: identity.sign_bytes(&payload),
    };
    let json = serde_json::to_string_pretty(&settings)
        .map_err(|e| format!("Failed to serialize recovery settings: {}", e))?;
    atomic_write(path, json.as_bytes())
}

/// Ok(None) when no settings file exists (volatile default); Ok(Some(flag)) for a
/// valid root-signed settings file; Err when it is invalid or tampered.
pub fn read_verified_settings(
    path: &Path,
    host_pubkey: &[u8; 32],
    host_address: &str,
) -> Result<Option<bool>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read recovery settings: {}", e))?;
    let s: SignedRecoverySettings = serde_json::from_str(&raw)
        .map_err(|e| format!("Failed to parse recovery settings: {}", e))?;
    if s.format != RECOVERY_SETTINGS_FORMAT || s.version != SNAPSHOT_VERSION {
        return Err("Unsupported recovery settings format".to_string());
    }
    if s.host_address != host_address
        || s.signer_pubkey_hex.to_lowercase() != hex::encode(host_pubkey)
    {
        return Err(
            "Recovery settings were not signed by the sole root-certificate host".to_string(),
        );
    }
    let payload = canonical_settings_payload(
        &s.host_address,
        s.auto_recovery,
        s.updated_at_ms,
        &s.signer_pubkey_hex,
    );
    verify_ed25519_signature(host_pubkey, &payload, &s.signature_hex)
        .map_err(|e| format!("Recovery settings signature rejected: {}", e))?;
    Ok(Some(s.auto_recovery))
}

pub fn extract_hyperlinks(body: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let schemes = ["https://", "http://", "dnis://", "elysium-irc://", "gopher://"];
    for token in body.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        let start = schemes.iter().filter_map(|s| lower.find(s)).min();
        if let Some(idx) = start {
            let url = token[idx..].trim_end_matches(|c: char| ".,;:!?)]}>\"'".contains(c));
            if url.len() > 8 && !out.iter().any(|u| u == url) {
                out.push(url.to_string());
            }
        }
    }
    out
}

#[derive(Serialize)]
struct ExportMessage<'a> {
    #[serde(flatten)]
    message: &'a ChatMessage,
    hyperlinks: Vec<String>,
}

#[derive(Serialize)]
struct ExportChannel<'a> {
    name: &'a str,
    topic: &'a str,
    topic_locked: bool,
    created_at_ms: u64,
    messages: Vec<ExportMessage<'a>>,
}

pub fn iso_utc(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let millis = ms % 1000;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y, mo, d, h, m, s, millis
    )
}

pub fn normalize_export_format(raw: &str) -> Result<&'static str, EngineError> {
    match raw.trim().to_lowercase().as_str() {
        "" | "json" => Ok("json"),
        "txt" | "text" => Ok("txt"),
        "md" | "markdown" => Ok("md"),
        other => Err(EngineError::new(
            "INVALID_EXPORT_FORMAT",
            format!("Unsupported export format '{}'. Use json, txt, or md.", other),
        )),
    }
}

pub fn export_chat(
    cert: &RootCertificate,
    host_nick: &str,
    channels: &BTreeMap<String, Channel>,
    banned: &BTreeSet<String>,
    muted: &BTreeSet<String>,
    auto_recovery: bool,
    format: &str,
    files: &[crate::files::StoredFile],
) -> Result<ChatExport, EngineError> {
    let fmt = normalize_export_format(format)?;
    let exported_at_ms = now_ms();
    let channel_count = channels.len();
    let message_count: usize = channels.values().map(|c| c.messages.len()).sum();
    let stamp = iso_utc(exported_at_ms).replace([':', '.'], "-");

    let (content, content_type, ext) = match fmt {
        "json" => {
            let chans: Vec<ExportChannel> = channels
                .values()
                .map(|c| ExportChannel {
                    name: &c.name,
                    topic: &c.topic,
                    topic_locked: c.topic_locked,
                    created_at_ms: c.created_at_ms,
                    messages: c
                        .messages
                        .iter()
                        .map(|m| ExportMessage {
                            message: m,
                            hyperlinks: extract_hyperlinks(&m.body),
                        })
                        .collect(),
                })
                .collect();
            let speakers: BTreeSet<&str> = channels
                .values()
                .flat_map(|c| c.messages.iter().map(|m| m.sender.as_str()))
                .collect();
            let doc = serde_json::json!({
                "format": "elysiumx2-dnis-irc-chat-export",
                "version": 1,
                "exported_at_ms": exported_at_ms,
                "exported_at_utc": iso_utc(exported_at_ms),
                "host_address": cert.address,
                "host_nick": host_nick,
                "root_cert_fingerprint_sha3_256": cert.cert_fingerprint_sha3_256,
                "auto_recovery": auto_recovery,
                "channel_count": channel_count,
                "message_count": message_count,
                "speakers": speakers,
                "banned_nicks": banned,
                "muted_nicks": muted,
                "channels": chans,
                "shared_file_count": files.len(),
                "shared_files": files.iter().map(|f| serde_json::json!({
                    "id": f.meta.id,
                    "filename": f.meta.filename,
                    "mime_type": f.meta.mime_type,
                    "size": f.meta.size,
                    "sha256": f.meta.sha256,
                    "uploader": f.meta.uploader,
                    "channel": f.meta.channel,
                    "uploaded_at_ms": f.meta.uploaded_at_ms,
                    "data_base64": crate::files::encode_base64(&f.data),
                })).collect::<Vec<_>>(),
            });
            (
                serde_json::to_string_pretty(&doc).unwrap_or_default(),
                "application/json; charset=utf-8",
                "json",
            )
        }
        "txt" => {
            let mut s = String::new();
            s.push_str("ElysiumX2 DNIS IRC Chat Export\n");
            s.push_str(&format!("Host address : {}\n", cert.address));
            s.push_str(&format!("Host nick    : {}\n", host_nick));
            s.push_str(&format!("Exported     : {}\n", iso_utc(exported_at_ms)));
            s.push_str(&format!(
                "Channels     : {}   Messages: {}\n",
                channel_count, message_count
            ));
            for c in channels.values() {
                s.push_str(&format!("\n=== {} ===\nTopic: {}\n", c.name, c.topic));
                for m in &c.messages {
                    s.push_str(&format_line(m, false));
                }
            }
            if !files.is_empty() {
                s.push_str(&format!("\n=== Shared files ({}) ===\n", files.len()));
                for f in files {
                    s.push_str(&format!(
                        "- {} ({} bytes, {}, {}, uploaded by {} in {}) sha256={}",
                        f.meta.filename, f.meta.size, f.meta.mime_type, f.meta.id, f.meta.uploader, f.meta.channel, f.meta.sha256
                    ));
                }
            }
            (s, "text/plain; charset=utf-8", "txt")
        }
        _ => {
            let mut s = String::new();
            s.push_str("# ElysiumX2 DNIS IRC Chat Export\n\n");
            s.push_str(&format!("- **Host address:** {}\n", cert.address));
            s.push_str(&format!("- **Host nick:** {}\n", host_nick));
            s.push_str(&format!("- **Exported:** {}\n", iso_utc(exported_at_ms)));
            s.push_str(&format!(
                "- **Channels:** {} · **Messages:** {}\n",
                channel_count, message_count
            ));
            for c in channels.values() {
                s.push_str(&format!("\n## {}\n\n> {}\n\n", c.name, c.topic));
                for m in &c.messages {
                    s.push_str(&format_line(m, true));
                }
            }
            if !files.is_empty() {
                s.push_str(&format!("\n## Shared files ({})\n\n", files.len()));
                for f in files {
                    s.push_str(&format!(
                        "- **{}** ({} bytes, {}, uploaded by {} in {}) `sha256={}`\n",
                        f.meta.filename, f.meta.size, f.meta.mime_type, f.meta.uploader, f.meta.channel, f.meta.sha256
                    ));
                }
            }
            (s, "text/markdown; charset=utf-8", "md")
        }
    };

    Ok(ChatExport {
        format: fmt.to_string(),
        filename: format!("dnis-irc-chat-{}-{}.{}", cert.label, stamp, ext),
        content_type: content_type.to_string(),
        content,
        channel_count,
        message_count,
    })
}

fn format_line(m: &ChatMessage, md: bool) -> String {
    let time = iso_utc(m.timestamp_ms);
    let host = if m.is_host_root_admin { " (host)" } else { "" };
    let body = if m.deleted {
        "[deleted by host root admin]".to_string()
    } else {
        m.body.replace('\n', "\n    ")
    };
    let mut line = if md {
        format!("- [{}] **{}{}**: {}\n", time, m.sender, host, body)
    } else {
        format!("[{}] <{}{}> {}\n", time, m.sender, host, body)
    };
    if !m.deleted && !m.reactions.is_empty() {
        let r: Vec<String> = m
            .reactions
            .iter()
            .map(|(e, n)| format!("{} ({})", e, n.join(", ")))
            .collect();
        line.push_str(&format!("    reactions: {}\n", r.join(" | ")));
    }
    line
}
