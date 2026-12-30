use crate::garlic::{GarlicFrame, DEFAULT_GOSSIP_TTL};
use crate::identity::{now_ms, verify_ed25519_signature, HostIdentity, RootCertificate};
use crate::ratelimit::RateLimiter;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

pub const MAX_MESSAGES_PER_CHANNEL: usize = 500;
pub const MAX_MESSAGE_LEN: usize = 4000;
pub const MODERATION_TIMESTAMP_WINDOW_MS: u64 = 60_000;

/// Commands and actions permanently forbidden by protocol design.
/// Subordinate admins or privilege delegation are impossible because only the
/// sole root-certificate host of this elysium-irc:// address has authority.
pub const FORBIDDEN_ADMIN_DELEGATION_ACTIONS: &[&str] = &[
    "op",
    "deop",
    "addadmin",
    "add_admin",
    "admin_add",
    "deladmin",
    "removeadmin",
    "promote",
    "demote",
    "grant",
    "revoke",
    "setadmin",
    "set_admin",
    "subadmin",
    "sub_admin",
    "delegate",
    "delegate_admin",
    "mod",
    "addmod",
    "add_mod",
    "halfop",
    "superop",
    "chanop",
    "oper",
    "sajoin",
    "samode",
    "giveop",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineError {
    pub code: String,
    pub message: String,
}

impl EngineError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }

    pub fn subordinate_admin_forbidden(attempted: &str) -> Self {
        Self::new(
            "SUBORDINATE_ADMIN_FORBIDDEN",
            format!(
                "Action '{}' rejected: subordinate admins and privilege delegation are permanently forbidden by protocol design to prevent social-engineering takeover. Only the sole root-certificate host of this elysium-irc:// address has administrative authority.",
                attempted
            ),
        )
    }
}

pub fn is_forbidden_admin_action(raw: &str) -> bool {
    let normalized = raw
        .trim()
        .trim_start_matches('/')
        .to_lowercase()
        .replace('-', "_");
    FORBIDDEN_ADMIN_DELEGATION_ACTIONS.contains(&normalized.as_str())
}

pub fn sanitize_channel_name(raw: &str) -> Result<String, EngineError> {
    let trimmed = raw.trim().to_lowercase();
    let without_hash = trimmed.strip_prefix('#').unwrap_or(&trimmed);
    if without_hash.is_empty() || without_hash.len() > 32 {
        return Err(EngineError::new(
            "INVALID_CHANNEL",
            "Channel name must be 1–32 characters",
        ));
    }
    if !without_hash
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(EngineError::new(
            "INVALID_CHANNEL",
            "Channel name may only contain a-z, 0-9, '-', and '_'",
        ));
    }
    Ok(format!("#{}", without_hash))
}

pub fn sanitize_nick(raw: &str) -> Result<String, EngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 28 {
        return Err(EngineError::new(
            "INVALID_NICK",
            "Nickname must be 1–28 characters",
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(EngineError::new(
            "INVALID_NICK",
            "Nickname may only contain letters, digits, '_', '-', and '.'",
        ));
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub id: String,
    pub channel: String,
    pub sender: String,
    pub is_host_root_admin: bool,
    pub body: String,
    pub timestamp_ms: u64,
    pub reactions: BTreeMap<String, Vec<String>>,
    pub garlic_frame_id: String,
    pub deleted: bool,
    /// Present when this chat message is a session file-share card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<crate::files::SharedFileMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Channel {
    pub name: String,
    pub topic: String,
    pub topic_locked: bool,
    pub created_at_ms: u64,
    pub messages: VecDeque<ChatMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPresence {
    pub nick: String,
    /// Strictly true ONLY for the single root-certificate host identity.
    /// Never true for any other user; subordinate admins do not exist.
    pub is_host_root_admin: bool,
    pub joined_at_ms: u64,
    pub last_seen_ms: u64,
    pub muted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModerationRequest {
    pub action: String,
    pub channel: Option<String>,
    pub target: Option<String>,
    pub message_id: Option<String>,
    pub topic: Option<String>,
    pub reason: Option<String>,
    pub nonce: String,
    pub timestamp_ms: u64,
    pub signer_pubkey_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModerationResult {
    pub action: String,
    pub verified_root_admin: bool,
    pub summary: String,
    pub garlic_frame: GarlicFrame,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelSummary {
    pub name: String,
    pub topic: String,
    pub topic_locked: bool,
    pub message_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedState {
    channels: BTreeMap<String, Channel>,
    banned_nicks: BTreeSet<String>,
    muted_nicks: BTreeSet<String>,
    message_seq: u64,
}

pub fn canonical_moderation_payload(req: &ModerationRequest) -> Vec<u8> {
    format!(
        "ELYSIUM-IRC-MOD|v1|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        req.action.trim().to_lowercase(),
        req.channel.as_deref().unwrap_or(""),
        req.target.as_deref().unwrap_or(""),
        req.message_id.as_deref().unwrap_or(""),
        req.topic.as_deref().unwrap_or(""),
        req.reason.as_deref().unwrap_or(""),
        req.nonce,
        req.timestamp_ms,
        req.signer_pubkey_hex.to_lowercase()
    )
    .into_bytes()
}

pub struct IrcEngine {
    identity: HostIdentity,
    /// Immutable single root-certificate admin public key.
    /// There is intentionally NO admin list, NO role table, and NO delegation API.
    host_admin_pubkey: [u8; 32],
    host_nick: String,
    channels: BTreeMap<String, Channel>,
    users: BTreeMap<String, UserPresence>,
    banned_nicks: BTreeSet<String>,
    muted_nicks: BTreeSet<String>,
    used_nonces: HashSet<String>,
    rate_limiter: RateLimiter,
    message_seq: u64,
    /// Container data dir (root identity, signed recovery settings, chat-snapshot.json).
    data_dir: Option<PathBuf>,
    /// Auto-Recovery (Container Snapshot). OFF by default: chat is volatile.
    auto_recovery: bool,
    restored_from_snapshot: bool,
    restored_message_count: usize,
    last_snapshot_error: Option<String>,
    startup_recovery_error: Option<String>,
    /// Server-issued, single-use host auth challenges: nonce -> expires_at_ms.
    pending_host_challenges: BTreeMap<String, u64>,
    /// Nonces already consumed (replay protection), nonce -> expires_at_ms.
    used_host_challenges: BTreeMap<String, u64>,
    keys_dir: Option<String>,
    container_label: Option<String>,
    container_port: Option<u64>,
    /// Fresh random hash of this live IRC session (changes on every core start).
    live_session_id: String,
    /// Session-scoped shared files, strictly volatile RAM.
    shared_files: Vec<crate::files::StoredFile>,
    /// Per-session 256-bit key for authenticated GarlicFrame encryption.
    session_garlic_key: [u8; 32],
}

pub const HOST_CHALLENGE_TTL_MS: u64 = 60_000;
const MAX_PENDING_HOST_CHALLENGES: usize = 256;

impl IrcEngine {
    pub fn new(identity: HostIdentity, state_dir: Option<&Path>) -> Self {
        let host_admin_pubkey = identity.public_key_bytes();
        let host_nick = format!("host_{}", identity.certificate.label);
        let now = now_ms();

        let mut channels = BTreeMap::new();
        channels.insert(
            "#general".to_string(),
            Channel {
                name: "#general".to_string(),
                topic: format!(
                    "Welcome to {} — Sovereign ElysiumX² DNIS IRC (Sole Root-Cert Host Admin)",
                    identity.certificate.address
                ),
                topic_locked: false,
                created_at_ms: now,
                messages: VecDeque::new(),
            },
        );
        channels.insert(
            "#announcements".to_string(),
            Channel {
                name: "#announcements".to_string(),
                topic: "Host root-certificate announcements".to_string(),
                topic_locked: true,
                created_at_ms: now,
                messages: VecDeque::new(),
            },
        );

        let mut users = BTreeMap::new();
        users.insert(
            host_nick.to_lowercase(),
            UserPresence {
                nick: host_nick.clone(),
                is_host_root_admin: true,
                joined_at_ms: now,
                last_seen_ms: now,
                muted: false,
            },
        );

        let data_dir = state_dir.map(|d| d.to_path_buf());
        let mut engine = Self {
            identity,
            host_admin_pubkey,
            host_nick,
            channels,
            users,
            banned_nicks: BTreeSet::new(),
            muted_nicks: BTreeSet::new(),
            used_nonces: HashSet::new(),
            rate_limiter: RateLimiter::new(12, 10_000),
            message_seq: 0,
            data_dir,
            auto_recovery: false,
            restored_from_snapshot: false,
            restored_message_count: 0,
            last_snapshot_error: None,
            startup_recovery_error: None,
            pending_host_challenges: BTreeMap::new(),
            used_host_challenges: BTreeMap::new(),
            keys_dir: None,
            container_label: None,
            container_port: None,
            live_session_id: crate::files::new_live_session_id(),
            shared_files: Vec::new(),
            session_garlic_key: {
                let mut k = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut k);
                k
            },
        };
        engine.init_recovery();
        engine
    }

    pub fn with_rate_limit(mut self, max_events: usize, window_ms: u64) -> Self {
        self.rate_limiter = RateLimiter::new(max_events, window_ms);
        self
    }

    pub fn certificate(&self) -> &RootCertificate {
        &self.identity.certificate
    }

    pub fn session_garlic_key(&self) -> &[u8; 32] {
        &self.session_garlic_key
    }

    pub fn host_nick(&self) -> &str {
        &self.host_nick
    }

    pub fn host_admin_pubkey(&self) -> [u8; 32] {
        self.host_admin_pubkey
    }

    /// Sign a moderation action using the host's own root Ed25519 private key.
    pub fn sign_moderation_as_host(&self, mut req: ModerationRequest) -> ModerationRequest {
        req.signer_pubkey_hex = hex::encode(self.host_admin_pubkey);
        let payload = canonical_moderation_payload(&req);
        req.signature_hex = self.identity.sign_bytes(&payload);
        req
    }

    #[doc(hidden)]
    pub fn expire_host_challenge_for_test(&mut self, nonce: &str) {
        if let Some(exp) = self.pending_host_challenges.get_mut(nonce) {
            *exp = 1;
        }
    }

    pub fn set_container_info(&mut self, keys_dir: Option<String>, label: Option<String>, port: Option<u64>) {
        self.keys_dir = keys_dir;
        self.container_label = label;
        self.container_port = port;
    }

    fn prune_host_challenges(&mut self, now: u64) {
        self.pending_host_challenges.retain(|_, exp| *exp > now);
        self.used_host_challenges.retain(|_, exp| *exp > now);
    }

    /// Issue a fresh, single-use, 60-second host authentication challenge.
    pub fn issue_host_challenge(&mut self) -> (String, u64, u64) {
        let now = now_ms();
        self.prune_host_challenges(now);
        if self.pending_host_challenges.len() >= MAX_PENDING_HOST_CHALLENGES {
            // Drop the oldest pending challenge to bound memory.
            if let Some(k) = self
                .pending_host_challenges
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                self.pending_host_challenges.remove(&k);
            }
        }
        let mut bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
        let nonce = hex::encode(bytes);
        let expires = now + HOST_CHALLENGE_TTL_MS;
        self.pending_host_challenges.insert(nonce.clone(), expires);
        (nonce, expires, HOST_CHALLENGE_TTL_MS)
    }

    fn take_pending_challenge(&mut self, challenge: &str) -> Result<u64, EngineError> {
        let now = now_ms();
        let challenge = challenge.trim();
        if self.used_host_challenges.get(challenge).map(|e| *e > now).unwrap_or(false) {
            return Err(EngineError::new(
                "CHALLENGE_REPLAYED",
                "Host challenge was already used (replay blocked); request a new challenge",
            ));
        }
        match self.pending_host_challenges.get(challenge).copied() {
            Some(exp) if exp > now => Ok(exp),
            Some(_) => {
                self.pending_host_challenges.remove(challenge);
                Err(EngineError::new("CHALLENGE_EXPIRED", "Host challenge expired; request a new challenge"))
            }
            None => Err(EngineError::new(
                "CHALLENGE_UNKNOWN",
                "Host challenge was not issued by this server, already used, or expired",
            )),
        }
    }

    /// Local-only signing helper: signs ONLY a challenge this core issued and that
    /// is still pending. It can never sign arbitrary attacker-supplied payloads.
    pub fn sign_issued_host_challenge(&mut self, challenge: &str) -> Result<String, EngineError> {
        self.take_pending_challenge(challenge)?;
        Ok(self.sign_challenge_as_host(challenge.trim()))
    }

    /// Verify a root-cert host authentication response: the challenge must be a
    /// server-issued, unexpired, unused nonce and the Ed25519 signature must
    /// verify against the sole root public key. The nonce is consumed on every
    /// attempt, so replay is impossible.
    pub fn verify_issued_host_challenge(&mut self, challenge: &str, signature_hex: &str) -> Result<(), EngineError> {
        let exp = self.take_pending_challenge(challenge)?;
        let key = challenge.trim().to_string();
        self.pending_host_challenges.remove(&key);
        self.used_host_challenges.insert(key.clone(), exp);
        self.verify_host_challenge(&key, signature_hex)
    }

    /// Unified DNIS sub-protocol service descriptor for the DNIS protocol router.
    pub fn dnis_service_descriptor(&self) -> serde_json::Value {
        serde_json::json!({
            "service": "irc",
            "protocol": "elysium-irc",
            "hostAddress": self.identity.certificate.address,
            "rootPublicKeyHex": self.identity.certificate.public_key_hex,
            "rootCertFingerprintSha3_256": self.identity.certificate.cert_fingerprint_sha3_256,
            "port": self.container_port,
            "status": "online",
            "containerLabel": self.container_label.clone().unwrap_or_else(|| self.identity.certificate.label.clone()),
            "keysDir": self.keys_dir,
            "soleAdminEnforced": true,
            "soleAdminInvariant": "SOLE_ROOT_CERT_HOST_ONLY:NO_SUBORDINATE_ADMINS",
        })
    }

    pub fn moderation_lists(&self) -> (Vec<String>, Vec<String>) {
        (
            self.banned_nicks.iter().cloned().collect(),
            self.muted_nicks.iter().cloned().collect(),
        )
    }

    pub fn sign_challenge_as_host(&self, challenge: &str) -> String {
        let payload = format!("ELYSIUM-IRC-HOST-CHALLENGE|v1|{}", challenge);
        self.identity.sign_bytes(payload.as_bytes())
    }

    pub fn verify_host_challenge(&self, challenge: &str, signature_hex: &str) -> Result<(), EngineError> {
        let payload = format!("ELYSIUM-IRC-HOST-CHALLENGE|v1|{}", challenge);
        verify_ed25519_signature(&self.host_admin_pubkey, payload.as_bytes(), signature_hex)
            .map_err(|e| EngineError::new("UNAUTHORIZED_NOT_ROOT_ADMIN", e))
    }

    pub fn list_channels(&self) -> Vec<ChannelSummary> {
        self.channels
            .values()
            .map(|c| ChannelSummary {
                name: c.name.clone(),
                topic: c.topic.clone(),
                topic_locked: c.topic_locked,
                message_count: c.messages.iter().filter(|m| !m.deleted).count(),
            })
            .collect()
    }

    pub fn list_users(&self) -> Vec<UserPresence> {
        let mut list: Vec<UserPresence> = self.users.values().cloned().collect();
        // Always place the single verified Host Root Admin first
        list.sort_by(|a, b| {
            b.is_host_root_admin
                .cmp(&a.is_host_root_admin)
                .then_with(|| a.nick.to_lowercase().cmp(&b.nick.to_lowercase()))
        });
        list
    }

    pub fn get_channel(&self, raw_channel: &str) -> Result<&Channel, EngineError> {
        let name = sanitize_channel_name(raw_channel)?;
        self.channels
            .get(&name)
            .ok_or_else(|| EngineError::new("CHANNEL_NOT_FOUND", format!("Channel {} not found", name)))
    }

    pub fn join_user(&mut self, raw_nick: &str, as_verified_host: bool) -> Result<UserPresence, EngineError> {
        let nick = sanitize_nick(raw_nick)?;
        let key = nick.to_lowercase();

        if self.banned_nicks.contains(&key) {
            return Err(EngineError::new(
                "USER_BANNED",
                format!("User '{}' is banned by the host root admin", nick),
            ));
        }

        // Prevent non-host users from impersonating the host_nick
        if key == self.host_nick.to_lowercase() && !as_verified_host {
            return Err(EngineError::new(
                "HOST_NICK_RESERVED",
                "This nickname is reserved for the sole root-certificate host admin",
            ));
        }

        // Even if as_verified_host is true, only the canonical host_nick carries the root admin badge
        let is_host = as_verified_host && key == self.host_nick.to_lowercase();
        let now = now_ms();
        let presence = UserPresence {
            nick,
            is_host_root_admin: is_host,
            joined_at_ms: now,
            last_seen_ms: now,
            muted: self.muted_nicks.contains(&key),
        };
        self.users.insert(key, presence.clone());
        Ok(presence)
    }

    pub fn part_user(&mut self, raw_nick: &str) -> Result<(), EngineError> {
        let nick = sanitize_nick(raw_nick)?;
        let key = nick.to_lowercase();
        if key == self.host_nick.to_lowercase() {
            return Ok(());
        }
        self.users.remove(&key);
        Ok(())
    }

    pub fn send_message(
        &mut self,
        raw_channel: &str,
        raw_sender: &str,
        body: &str,
        as_verified_host: bool,
    ) -> Result<(ChatMessage, GarlicFrame), EngineError> {
        let channel_name = sanitize_channel_name(raw_channel)?;
        let sender = sanitize_nick(raw_sender)?;
        let sender_key = sender.to_lowercase();

        let trimmed = body.trim();
        if trimmed.is_empty() {
            return Err(EngineError::new("EMPTY_MESSAGE", "Message cannot be empty"));
        }
        if trimmed.len() > MAX_MESSAGE_LEN {
            return Err(EngineError::new(
                "MESSAGE_TOO_LONG",
                format!("Message exceeds {} bytes", MAX_MESSAGE_LEN),
            ));
        }

        // Intercept any slash command attempting subordinate-admin delegation
        if let Some(rest) = trimmed.strip_prefix('/') {
            let cmd = rest.split_whitespace().next().unwrap_or("");
            if is_forbidden_admin_action(cmd) {
                return Err(EngineError::subordinate_admin_forbidden(cmd));
            }
        }

        if self.banned_nicks.contains(&sender_key) {
            return Err(EngineError::new("USER_BANNED", "You are banned from this IRC host"));
        }
        if self.muted_nicks.contains(&sender_key) {
            return Err(EngineError::new("USER_MUTED", "You are muted by the host root admin"));
        }

        if sender_key == self.host_nick.to_lowercase() && !as_verified_host {
            return Err(EngineError::new(
                "HOST_NICK_RESERVED",
                "Cannot send messages as the host root admin without root-certificate authentication",
            ));
        }

        let now = now_ms();
        if !as_verified_host {
            if let Err(retry_ms) = self.rate_limiter.check_and_record(&sender_key, now) {
                return Err(EngineError::new(
                    "RATE_LIMITED",
                    format!("Flood protection triggered; retry in {} ms", retry_ms),
                ));
            }
        }

        if !self.channels.contains_key(&channel_name) {
            return Err(EngineError::new(
                "CHANNEL_NOT_FOUND",
                format!("Channel {} does not exist", channel_name),
            ));
        }

        // Ensure user is present
        let is_host = as_verified_host && sender_key == self.host_nick.to_lowercase();
        self.users
            .entry(sender_key.clone())
            .and_modify(|u| u.last_seen_ms = now)
            .or_insert(UserPresence {
                nick: sender.clone(),
                is_host_root_admin: is_host,
                joined_at_ms: now,
                last_seen_ms: now,
                muted: false,
            });

        self.message_seq += 1;
        let mut hasher = Sha3_256::new();
        hasher.update(self.identity.certificate.address.as_bytes());
        hasher.update(channel_name.as_bytes());
        hasher.update(sender.as_bytes());
        hasher.update(now.to_be_bytes());
        hasher.update(self.message_seq.to_be_bytes());
        let id = hex::encode(hasher.finalize())[..16].to_string();

        let payload_json = serde_json::json!({
            "id": id,
            "channel": channel_name,
            "sender": sender,
            "is_host_root_admin": is_host,
            "body": trimmed,
            "timestamp_ms": now,
        })
        .to_string();

        let frame = GarlicFrame::seal_encrypted(
            &self.session_garlic_key,
            &self.identity.certificate.address,
            "chat",
            &payload_json,
            DEFAULT_GOSSIP_TTL,
            now,
        );

        let msg = ChatMessage {
            id,
            channel: channel_name.clone(),
            sender,
            is_host_root_admin: is_host,
            body: trimmed.to_string(),
            timestamp_ms: now,
            reactions: BTreeMap::new(),
            garlic_frame_id: frame.frame_id.clone(),
            deleted: false,
            file: None,
        };

        let ch = self.channels.get_mut(&channel_name).unwrap();
        ch.messages.push_back(msg.clone());
        while ch.messages.len() > MAX_MESSAGES_PER_CHANNEL {
            ch.messages.pop_front();
        }

        let _ = self.save_state();
        Ok((msg, frame))
    }

    pub fn toggle_reaction(
        &mut self,
        raw_channel: &str,
        message_id: &str,
        raw_nick: &str,
        emoji: &str,
    ) -> Result<ChatMessage, EngineError> {
        let channel_name = sanitize_channel_name(raw_channel)?;
        let nick = sanitize_nick(raw_nick)?;
        let nick_key = nick.to_lowercase();
        if self.banned_nicks.contains(&nick_key) {
            return Err(EngineError::new("USER_BANNED", "You are banned from this IRC host"));
        }
        if self.muted_nicks.contains(&nick_key) {
            return Err(EngineError::new("USER_MUTED", "You are muted by the host root admin"));
        }
        let emoji_trimmed = emoji.trim();
        if emoji_trimmed.is_empty() || emoji_trimmed.len() > 32 {
            return Err(EngineError::new("INVALID_EMOJI", "Invalid emoji reaction"));
        }

        let ch = self
            .channels
            .get_mut(&channel_name)
            .ok_or_else(|| EngineError::new("CHANNEL_NOT_FOUND", "Channel not found"))?;

        let msg = ch
            .messages
            .iter_mut()
            .find(|m| m.id == message_id && !m.deleted)
            .ok_or_else(|| EngineError::new("MESSAGE_NOT_FOUND", "Message not found"))?;

        let entry = msg.reactions.entry(emoji_trimmed.to_string()).or_default();
        if let Some(pos) = entry.iter().position(|n| n.eq_ignore_ascii_case(&nick)) {
            entry.remove(pos);
            if entry.is_empty() {
                msg.reactions.remove(emoji_trimmed);
            }
        } else {
            entry.push(nick);
        }

        let cloned = msg.clone();
        let _ = self.save_state();
        Ok(cloned)
    }

    pub fn search_messages(&self, query: &str, channel: Option<&str>) -> Vec<ChatMessage> {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return Vec::new();
        }
        let target_channel = channel.and_then(|c| sanitize_channel_name(c).ok());
        let mut results = Vec::new();
        for (name, ch) in &self.channels {
            if let Some(ref tc) = target_channel {
                if name != tc {
                    continue;
                }
            }
            for msg in &ch.messages {
                if msg.deleted {
                    continue;
                }
                if msg.body.to_lowercase().contains(&q) || msg.sender.to_lowercase().contains(&q) {
                    results.push(msg.clone());
                }
            }
        }
        results.sort_by(|a, b| b.timestamp_ms.cmp(&a.timestamp_ms));
        results.truncate(100);
        results
    }

    /// Execute a cryptographically verified host-only moderation action.
    ///
    /// Enforces:
    /// 1. Any subordinate-admin / OP / delegation action is ALWAYS rejected.
    /// 2. Signer public key MUST equal the single immutable host_admin_pubkey.
    /// 3. Timestamp MUST be within +/-60s and nonce MUST be fresh (anti-replay).
    /// 4. Ed25519 signature MUST verify against host_admin_pubkey.
    pub fn apply_moderation(&mut self, req: ModerationRequest) -> Result<ModerationResult, EngineError> {
        let action = req.action.trim().to_lowercase();

        // 1. Absolute protocol prohibition on subordinate admins — even if signed by host!
        if is_forbidden_admin_action(&action) {
            return Err(EngineError::subordinate_admin_forbidden(&action));
        }

        // 2. Verify signer public key matches the SOLE root-certificate host admin
        let expected_pubkey_hex = hex::encode(self.host_admin_pubkey);
        if req.signer_pubkey_hex.to_lowercase() != expected_pubkey_hex {
            return Err(EngineError::new(
                "UNAUTHORIZED_NOT_ROOT_ADMIN",
                "Moderation rejected: signer public key does not match the sole root-certificate host admin",
            ));
        }

        // 3. Anti-replay: nonce & timestamp freshness
        if req.nonce.trim().is_empty() || req.nonce.len() > 128 {
            return Err(EngineError::new("INVALID_NONCE", "Moderation nonce is required"));
        }
        if self.used_nonces.contains(&req.nonce) {
            return Err(EngineError::new(
                "REPLAY_DETECTED",
                "Moderation nonce was already used (replay blocked)",
            ));
        }
        let now = now_ms();
        let drift = now.abs_diff(req.timestamp_ms);
        if drift > MODERATION_TIMESTAMP_WINDOW_MS {
            return Err(EngineError::new(
                "EXPIRED_SIGNATURE",
                format!("Moderation timestamp outside allowed window (drift {} ms)", drift),
            ));
        }

        // 4. Cryptographic Ed25519 signature verification against sole root-cert key
        let canonical = canonical_moderation_payload(&req);
        verify_ed25519_signature(&self.host_admin_pubkey, &canonical, &req.signature_hex)
            .map_err(|e| EngineError::new("INVALID_SIGNATURE", e))?;

        self.used_nonces.insert(req.nonce.clone());

        let summary = match action.as_str() {
            "kick" => {
                let target = sanitize_nick(req.target.as_deref().unwrap_or(""))?;
                let key = target.to_lowercase();
                if key == self.host_nick.to_lowercase() {
                    return Err(EngineError::new("CANNOT_TARGET_HOST", "Cannot kick the host root admin"));
                }
                self.users.remove(&key);
                format!("Host Root Admin kicked '{}'", target)
            }
            "ban" => {
                let target = sanitize_nick(req.target.as_deref().unwrap_or(""))?;
                let key = target.to_lowercase();
                if key == self.host_nick.to_lowercase() {
                    return Err(EngineError::new("CANNOT_TARGET_HOST", "Cannot ban the host root admin"));
                }
                self.users.remove(&key);
                self.banned_nicks.insert(key);
                format!("Host Root Admin banned '{}'", target)
            }
            "unban" => {
                let target = sanitize_nick(req.target.as_deref().unwrap_or(""))?;
                self.banned_nicks.remove(&target.to_lowercase());
                format!("Host Root Admin unbanned '{}'", target)
            }
            "mute" => {
                let target = sanitize_nick(req.target.as_deref().unwrap_or(""))?;
                let key = target.to_lowercase();
                if key == self.host_nick.to_lowercase() {
                    return Err(EngineError::new("CANNOT_TARGET_HOST", "Cannot mute the host root admin"));
                }
                self.muted_nicks.insert(key.clone());
                if let Some(u) = self.users.get_mut(&key) {
                    u.muted = true;
                }
                format!("Host Root Admin muted '{}'", target)
            }
            "unmute" => {
                let target = sanitize_nick(req.target.as_deref().unwrap_or(""))?;
                let key = target.to_lowercase();
                self.muted_nicks.remove(&key);
                if let Some(u) = self.users.get_mut(&key) {
                    u.muted = false;
                }
                format!("Host Root Admin unmuted '{}'", target)
            }
            "topic_lock" => {
                let ch_name = sanitize_channel_name(req.channel.as_deref().unwrap_or(""))?;
                let ch = self
                    .channels
                    .get_mut(&ch_name)
                    .ok_or_else(|| EngineError::new("CHANNEL_NOT_FOUND", "Channel not found"))?;
                ch.topic_locked = true;
                format!("Host Root Admin locked topic in {}", ch_name)
            }
            "topic_unlock" => {
                let ch_name = sanitize_channel_name(req.channel.as_deref().unwrap_or(""))?;
                let ch = self
                    .channels
                    .get_mut(&ch_name)
                    .ok_or_else(|| EngineError::new("CHANNEL_NOT_FOUND", "Channel not found"))?;
                ch.topic_locked = false;
                format!("Host Root Admin unlocked topic in {}", ch_name)
            }
            "set_topic" => {
                let ch_name = sanitize_channel_name(req.channel.as_deref().unwrap_or(""))?;
                let topic = req.topic.as_deref().unwrap_or("").trim().to_string();
                let ch = self
                    .channels
                    .get_mut(&ch_name)
                    .ok_or_else(|| EngineError::new("CHANNEL_NOT_FOUND", "Channel not found"))?;
                if ch.topic_locked {
                    return Err(EngineError::new(
                        "TOPIC_LOCKED",
                        format!("Topic in {} is locked; unlock the topic before changing it", ch_name),
                    ));
                }
                ch.topic = topic.clone();
                format!("Host Root Admin updated topic in {} to '{}'", ch_name, topic)
            }
            "channel_create" => {
                let ch_name = sanitize_channel_name(req.channel.as_deref().unwrap_or(""))?;
                if self.channels.contains_key(&ch_name) {
                    return Err(EngineError::new("CHANNEL_EXISTS", "Channel already exists"));
                }
                let topic = req
                    .topic
                    .as_deref()
                    .unwrap_or("ElysiumX² DNIS IRC channel")
                    .trim()
                    .to_string();
                self.channels.insert(
                    ch_name.clone(),
                    Channel {
                        name: ch_name.clone(),
                        topic,
                        topic_locked: false,
                        created_at_ms: now,
                        messages: VecDeque::new(),
                    },
                );
                format!("Host Root Admin created channel {}", ch_name)
            }
            "channel_delete" => {
                let ch_name = sanitize_channel_name(req.channel.as_deref().unwrap_or(""))?;
                if ch_name == "#general" {
                    return Err(EngineError::new(
                        "CANNOT_DELETE_GENERAL",
                        "Cannot delete default #general channel",
                    ));
                }
                self.channels
                    .remove(&ch_name)
                    .ok_or_else(|| EngineError::new("CHANNEL_NOT_FOUND", "Channel not found"))?;
                format!("Host Root Admin deleted channel {}", ch_name)
            }
            "message_delete" => {
                let ch_name = sanitize_channel_name(req.channel.as_deref().unwrap_or(""))?;
                let msg_id = req.message_id.as_deref().unwrap_or("");
                let ch = self
                    .channels
                    .get_mut(&ch_name)
                    .ok_or_else(|| EngineError::new("CHANNEL_NOT_FOUND", "Channel not found"))?;
                let msg = ch
                    .messages
                    .iter_mut()
                    .find(|m| m.id == msg_id)
                    .ok_or_else(|| EngineError::new("MESSAGE_NOT_FOUND", "Message not found"))?;
                msg.deleted = true;
                msg.body = "[deleted by Host Root Admin]".to_string();
                msg.reactions.clear();
                format!("Host Root Admin deleted message {} in {}", msg_id, ch_name)
            }
            other => {
                return Err(EngineError::new(
                    "UNKNOWN_MODERATION_ACTION",
                    format!("Unknown moderation action '{}'", other),
                ));
            }
        };

        let frame = GarlicFrame::seal_encrypted(
            &self.session_garlic_key,
            &self.identity.certificate.address,
            "moderation",
            &serde_json::json!({
                "action": action,
                "summary": summary,
                "nonce": req.nonce,
                "timestamp_ms": req.timestamp_ms,
            })
            .to_string(),
            DEFAULT_GOSSIP_TTL,
            now,
        );

        let _ = self.save_state();
        Ok(ModerationResult {
            action,
            verified_root_admin: true,
            summary,
            garlic_frame: frame,
        })
    }

    fn current_state(&self) -> crate::snapshot::SnapshotState {
        crate::snapshot::SnapshotState {
            channels: self.channels.clone(),
            banned_nicks: self.banned_nicks.clone(),
            muted_nicks: self.muted_nicks.clone(),
            message_seq: self.message_seq,
            files: crate::files::to_snapshot_files(&self.shared_files),
        }
    }

    fn message_count(&self) -> usize {
        self.channels.values().map(|c| c.messages.len()).sum()
    }

    fn require_data_dir(&self) -> Result<PathBuf, EngineError> {
        self.data_dir.clone().ok_or_else(|| {
            EngineError::new(
                "NO_DATA_DIR",
                "Chat snapshots require a container data directory (start dnis-irc-core with --state-dir)",
            )
        })
    }

    /// Startup: load the root-signed Auto-Recovery preference. Only when it is ON
    /// is the signed chat-snapshot.json verified and reloaded. A tampered or
    /// invalid snapshot is rejected fail-closed (never loaded) and the daemon
    /// starts with a fresh volatile chat state.
    fn init_recovery(&mut self) {
        let Some(dir) = self.data_dir.clone() else {
            return;
        };
        let addr = self.identity.certificate.address.clone();
        match crate::snapshot::read_verified_settings(
            &crate::snapshot::settings_path(&dir),
            &self.host_admin_pubkey,
            &addr,
        ) {
            Ok(Some(flag)) => self.auto_recovery = flag,
            Ok(None) => self.auto_recovery = false,
            Err(e) => {
                self.auto_recovery = false;
                self.startup_recovery_error = Some(format!("Auto-Recovery settings rejected: {}", e));
                return;
            }
        }
        if !self.auto_recovery {
            return;
        }
        let snap_path = crate::snapshot::snapshot_path(&dir);
        if !snap_path.exists() {
            return;
        }
        match crate::snapshot::read_and_verify_snapshot(&snap_path, &self.host_admin_pubkey, &addr) {
            Ok(snap) => {
                let st = snap.state;
                if !st.channels.is_empty() {
                    self.channels = st.channels;
                }
                self.banned_nicks = st.banned_nicks;
                self.muted_nicks = st.muted_nicks;
                self.message_seq = st.message_seq;
                if let Ok(files) = crate::files::restore_snapshot_files(&st.files) {
                    self.shared_files = files;
                }
                self.restored_from_snapshot = true;
                self.restored_message_count = self.message_count();
            }
            Err(e) => {
                self.startup_recovery_error =
                    Some(format!("Saved chat snapshot rejected (fail-closed, not loaded): {}", e));
            }
        }
    }

    fn write_snapshot(&mut self, trigger: &str) -> Result<crate::snapshot::SignedChatSnapshot, EngineError> {
        let dir = self.require_data_dir()?;
        let snap = crate::snapshot::build_signed_snapshot(&self.identity, self.current_state(), trigger)
            .map_err(|e| EngineError::new("SNAPSHOT_WRITE_FAILED", e))?;
        crate::snapshot::write_signed_snapshot(&crate::snapshot::snapshot_path(&dir), &snap)
            .map_err(|e| EngineError::new("SNAPSHOT_WRITE_FAILED", e))?;
        self.last_snapshot_error = None;
        Ok(snap)
    }

    /// Persist state after a change: only writes the signed container snapshot
    /// while Auto-Recovery is ON. Otherwise chat history stays in memory only.
    pub fn save_state(&self) -> Result<(), String> {
        if !self.auto_recovery {
            return Ok(());
        }
        let Some(ref dir) = self.data_dir else {
            return Ok(());
        };
        let snap = crate::snapshot::build_signed_snapshot(&self.identity, self.current_state(), "auto")?;
        crate::snapshot::write_signed_snapshot(&crate::snapshot::snapshot_path(dir), &snap)
    }


    pub fn auto_recovery_enabled(&self) -> bool {
        self.auto_recovery
    }

    pub fn recovery_status(&self) -> crate::snapshot::RecoveryStatus {
        let snap_path = self.data_dir.as_ref().map(|d| crate::snapshot::snapshot_path(d));
        let (exists, saved_at, trigger) = match &snap_path {
            Some(p) if p.exists() => {
                let meta = fs::read_to_string(p)
                    .ok()
                    .and_then(|raw| serde_json::from_str::<crate::snapshot::SignedChatSnapshot>(&raw).ok());
                (
                    true,
                    meta.as_ref().map(|m| m.saved_at_ms),
                    meta.map(|m| m.trigger),
                )
            }
            _ => (false, None, None),
        };
        let verified = self.verified_disk_snapshot();
        let (saved_valid, saved_msgs, saved_at2, saved_invalid) = match &verified {
            Ok(Some(sn)) => (true, sn.message_count, Some(sn.saved_at_ms), None),
            Ok(None) => (false, 0, None, None),
            Err(e) => (false, 0, None, Some(e.clone())),
        };
        let saved_available = saved_valid && !self.restored_from_snapshot && !self.auto_recovery;
        let _ = saved_at2;
        crate::snapshot::RecoveryStatus {
            saved_snapshot_available: saved_available,
            saved_snapshot_available_camel: saved_available,
            saved_snapshot_valid: saved_valid,
            saved_snapshot_message_count: saved_msgs,
            saved_snapshot_invalid_reason: saved_invalid,
            auto_recovery: self.auto_recovery,
            mode: if self.auto_recovery {
                "auto-recovery".to_string()
            } else {
                "volatile".to_string()
            },
            data_dir: self.data_dir.as_ref().map(|d| d.display().to_string()),
            snapshot_path: snap_path.as_ref().map(|p| p.display().to_string()),
            snapshot_exists: exists,
            snapshot_saved_at_ms: saved_at,
            snapshot_trigger: trigger,
            restored_from_snapshot: self.restored_from_snapshot,
            restored_message_count: self.restored_message_count,
            last_snapshot_error: self.last_snapshot_error.clone(),
            startup_recovery_error: self.startup_recovery_error.clone(),
            channel_count: self.channels.len(),
            message_count: self.message_count(),
            sole_admin_policy:
                "Only the sole root-certificate host admin may save, export, or change chat recovery."
                    .to_string(),
        }
    }

    /// Signed host-admin action: turn Auto-Recovery ON or OFF. Turning ON writes a
    /// signed snapshot of the current chat immediately; turning OFF stops automatic
    /// disk snapshots (an existing snapshot is kept until cleared explicitly).
    pub fn set_auto_recovery(&mut self, enabled: bool) -> Result<crate::snapshot::RecoveryStatus, EngineError> {
        let dir = self.require_data_dir()?;
        crate::snapshot::write_signed_settings(
            &crate::snapshot::settings_path(&dir),
            &self.identity,
            enabled,
        )
        .map_err(|e| EngineError::new("RECOVERY_SETTINGS_WRITE_FAILED", e))?;
        self.auto_recovery = enabled;
        if enabled {
            self.startup_recovery_error = None;
            let live_empty = self.message_count() == 0;
            let disk = self.verified_disk_snapshot();
            match disk {
                // Live chat is empty and a valid signed snapshot exists: restore it
                // instead of overwriting the saved history with an empty state.
                Ok(Some(snap)) if live_empty && !self.restored_from_snapshot => {
                    self.apply_snapshot_state(snap);
                }
                Ok(Some(_)) => {
                    self.write_snapshot("auto")?;
                }
                Ok(None) => {
                    self.write_snapshot("auto")?;
                }
                // Never overwrite a snapshot that exists but failed verification silently
                // unless live chat actually has content.
                Err(e) => {
                    if live_empty {
                        self.auto_recovery = false;
                        let _ = crate::snapshot::write_signed_settings(
                            &crate::snapshot::settings_path(&dir),
                            &self.identity,
                            false,
                        );
                        return Err(EngineError::new(
                            "SNAPSHOT_INVALID",
                            format!("Auto-Recovery not enabled: saved snapshot failed verification and live chat is empty ({})", e),
                        ));
                    }
                    self.write_snapshot("auto")?;
                }
            }
        }
        Ok(self.recovery_status())
    }

    /// Ok(Some) = valid signed snapshot on disk; Ok(None) = none; Err = exists but invalid.
    fn verified_disk_snapshot(&self) -> Result<Option<crate::snapshot::SignedChatSnapshot>, String> {
        let Some(dir) = self.data_dir.as_ref() else {
            return Ok(None);
        };
        let p = crate::snapshot::snapshot_path(dir);
        if !p.exists() {
            return Ok(None);
        }
        crate::snapshot::read_and_verify_snapshot(
            &p,
            &self.host_admin_pubkey,
            &self.identity.certificate.address,
        )
        .map(Some)
    }

    fn apply_snapshot_state(&mut self, snap: crate::snapshot::SignedChatSnapshot) {
        let st = snap.state;
        if !st.channels.is_empty() {
            self.channels = st.channels;
        }
        self.banned_nicks = st.banned_nicks;
        self.muted_nicks = st.muted_nicks;
        self.message_seq = st.message_seq;
        // Snapshot integrity (incl. each file's SHA-256) was verified before applying.
        if let Ok(files) = crate::files::restore_snapshot_files(&st.files) {
            self.shared_files = files;
        }
        self.restored_from_snapshot = true;
        self.restored_message_count = self.message_count();
    }

    /// Host-only manual restore of a valid root-signed chat-snapshot.json into RAM.
    pub fn restore_saved_snapshot(&mut self) -> Result<crate::snapshot::RecoveryStatus, EngineError> {
        self.require_data_dir()?;
        match self.verified_disk_snapshot() {
            Ok(Some(snap)) => {
                self.apply_snapshot_state(snap);
                if self.auto_recovery {
                    self.write_snapshot("auto")?;
                }
                Ok(self.recovery_status())
            }
            Ok(None) => Err(EngineError::new("NO_SAVED_SNAPSHOT", "No saved chat-snapshot.json exists in the container")),
            Err(e) => Err(EngineError::new(
                "SNAPSHOT_INVALID",
                format!("Saved chat snapshot rejected (fail-closed, not loaded): {}", e),
            )),
        }
    }

    /// Manual Save Snapshot: writes a root-key-signed snapshot on demand even when
    /// Auto-Recovery is OFF.
    pub fn save_snapshot_manual(&mut self) -> Result<crate::snapshot::RecoveryStatus, EngineError> {
        self.write_snapshot("manual")?;
        Ok(self.recovery_status())
    }

    /// Clear Disk Snapshot: wipes chat-snapshot.json from the container data dir.
    pub fn clear_disk_snapshot(&mut self) -> Result<(bool, crate::snapshot::RecoveryStatus), EngineError> {
        let dir = self.require_data_dir()?;
        let p = crate::snapshot::snapshot_path(&dir);
        let existed = p.exists();
        if existed {
            fs::remove_file(&p).map_err(|e| {
                EngineError::new("SNAPSHOT_CLEAR_FAILED", format!("Failed to remove snapshot: {}", e))
            })?;
        }
        // Remove any leftover atomic-write temp files.
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with(".chat-snapshot.json.") && name.ends_with(".tmp") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        self.restored_from_snapshot = false;
        Ok((existed, self.recovery_status()))
    }


    pub fn live_session_id(&self) -> &str {
        &self.live_session_id
    }

    pub fn shared_files_total_bytes(&self) -> usize {
        self.shared_files.iter().map(|f| f.data.len()).sum()
    }

    /// Upload a session-scoped shared file (max 10 MiB) into volatile RAM and post
    /// a file-share card message into the channel. Ban/mute/topic rules of
    /// send_message apply; on any failure nothing is stored.
    pub fn share_file(
        &mut self,
        raw_channel: &str,
        raw_sender: &str,
        raw_filename: &str,
        raw_mime: &str,
        data_base64: &str,
        as_verified_host: bool,
    ) -> Result<(crate::files::SharedFileMeta, ChatMessage, GarlicFrame), EngineError> {
        use crate::files::*;
        // base64 expands by 4/3; reject obviously oversized payloads before decoding.
        if data_base64.len() > (MAX_FILE_BYTES / 3 + 1) * 4 + 4 {
            return Err(EngineError::new("FILE_TOO_LARGE", "Shared files are limited to 10 MB per file"));
        }
        let data = decode_base64(data_base64)
            .map_err(|e| EngineError::new("INVALID_FILE_DATA", e))?;
        if data.len() > MAX_FILE_BYTES {
            return Err(EngineError::new("FILE_TOO_LARGE", "Shared files are limited to 10 MB per file"));
        }
        if self.shared_files.len() >= MAX_SESSION_FILES {
            return Err(EngineError::new("SESSION_FILE_LIMIT", "This live IRC session already holds the maximum number of shared files"));
        }
        if self.shared_files_total_bytes() + data.len() > MAX_SESSION_FILE_BYTES {
            return Err(EngineError::new(
                "SESSION_STORAGE_FULL",
                "This live IRC session reached its 100 MB shared-file memory cap",
            ));
        }
        let filename = sanitize_filename(raw_filename);
        let mime_type = sanitize_mime(raw_mime);
        let channel_name = sanitize_channel_name(raw_channel)?;
        let sender = sanitize_nick(raw_sender)?;
        let body = format!("📎 shared file: {} ({} bytes)", filename, data.len());
        let (mut msg, frame) = self.send_message(&channel_name, &sender, &body, as_verified_host)?;
        let meta = SharedFileMeta {
            id: new_file_id(),
            filename,
            mime_type,
            size: data.len(),
            sha256: sha256_hex(&data),
            uploader: msg.sender.clone(),
            is_host_root_admin: msg.is_host_root_admin,
            channel: msg.channel.clone(),
            uploaded_at_ms: msg.timestamp_ms,
            live_session_id: self.live_session_id.clone(),
        };
        if let Some(ch) = self.channels.get_mut(&msg.channel) {
            if let Some(stored) = ch.messages.iter_mut().find(|m| m.id == msg.id) {
                stored.file = Some(meta.clone());
            }
        }
        msg.file = Some(meta.clone());
        self.shared_files.push(StoredFile { meta: meta.clone(), data });
        let _ = self.save_state();
        Ok((meta, msg, frame))
    }

    pub fn list_shared_files(&self, channel: Option<&str>) -> serde_json::Value {
        let filter = channel.and_then(|c| sanitize_channel_name(c).ok());
        let files: Vec<&crate::files::SharedFileMeta> = self
            .shared_files
            .iter()
            .map(|f| &f.meta)
            .filter(|m| filter.as_ref().map(|c| &m.channel == c).unwrap_or(true))
            .collect();
        serde_json::json!({
            "live_session_id": self.live_session_id,
            "files": files,
            "file_count": files.len(),
            "total_bytes": self.shared_files_total_bytes(),
            "max_file_bytes": crate::files::MAX_FILE_BYTES,
            "max_session_file_bytes": crate::files::MAX_SESSION_FILE_BYTES,
            "storage": "volatile-ram-live-session",
        })
    }

    pub fn get_shared_file(&self, id: &str) -> Result<(crate::files::SharedFileMeta, String), EngineError> {
        let id = id.trim().to_ascii_lowercase();
        self.shared_files
            .iter()
            .find(|f| f.meta.id == id)
            .map(|f| (f.meta.clone(), crate::files::encode_base64(&f.data)))
            .ok_or_else(|| EngineError::new("FILE_NOT_FOUND", "Shared file not found in this live IRC session (it may have been lost when the session ended without a host save)"))
    }

    pub fn export_chat(&self, format: &str) -> Result<crate::snapshot::ChatExport, EngineError> {
        crate::snapshot::export_chat(
            &self.identity.certificate,
            &self.host_nick,
            &self.channels,
            &self.banned_nicks,
            &self.muted_nicks,
            self.auto_recovery,
            format,
            &self.shared_files,
        )
    }
}
