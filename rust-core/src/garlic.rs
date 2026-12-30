use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

pub const DEFAULT_GOSSIP_TTL: u8 = 6;
pub const MAX_GOSSIP_TTL: u8 = 12;

/// Audited AES-256-GCM authenticated, bucket-padded garlic frame (v2), matching
/// elysiumx2-dnis-container's AES-256-GCM garlic transport cipher.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GarlicFrame {
    pub version: u8,
    pub frame_id: String,
    pub hop_ttl: u8,
    pub padded_size: usize,
    pub padding_bytes: usize,
    pub sender_address: String,
    pub payload_type: String,
    /// Empty for encrypted v2 frames; never carries plaintext over the wire.
    #[serde(default)]
    pub payload_json: String,
    #[serde(default)]
    pub encrypted: bool,
    /// "aes-256-gcm" for v2 encrypted frames.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    /// 96-bit (12-byte) AES-256-GCM nonce in hex (24 hex chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_hex: Option<String>,
    /// Base64-encoded AES-256-GCM ciphertext || 16-byte Poly/GCM auth tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext_b64: Option<String>,
    pub timestamp_ms: u64,
    /// SHA3-256 commitment over the frame header + ciphertext.
    pub integrity_hash: String,
}

pub fn select_padded_bucket(raw_len: usize) -> usize {
    if raw_len <= 1024 {
        1024
    } else if raw_len <= 4096 {
        4096
    } else if raw_len <= 16384 {
        16384
    } else {
        ((raw_len + 1023) / 1024) * 1024
    }
}

fn build_aad(
    version: u8,
    hop_ttl: u8,
    padded_size: usize,
    sender_address: &str,
    payload_type: &str,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + sender_address.len() + payload_type.len());
    aad.extend_from_slice(b"elysium-irc-garlic-aes256gcm-v2:");
    aad.push(version);
    aad.push(hop_ttl);
    aad.extend_from_slice(&(padded_size as u64).to_be_bytes());
    aad.extend_from_slice(sender_address.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(payload_type.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(&timestamp_ms.to_be_bytes());
    aad
}

fn compute_frame_commitment(aad: &[u8], nonce_hex: &str, ciphertext_b64: &str) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(b"elysium-irc-garlic-commit-v2:");
    hasher.update(aad);
    hasher.update(b"|");
    hasher.update(nonce_hex.as_bytes());
    hasher.update(b"|");
    hasher.update(ciphertext_b64.as_bytes());
    hex::encode(hasher.finalize())
}

impl GarlicFrame {
    /// Seal an authenticated AES-256-GCM bucket-padded garlic frame (v2).
    /// Plaintext is length-prefixed, padded with random bytes to the bucket size,
    /// and encrypted+authenticated with RustCrypto Aes256Gcm bound to header AAD.
    pub fn seal_encrypted(
        key: &[u8; 32],
        sender_address: &str,
        payload_type: &str,
        payload_json: &str,
        hop_ttl: u8,
        timestamp_ms: u64,
    ) -> Self {
        let clamped_ttl = hop_ttl.clamp(1, MAX_GOSSIP_TTL);
        let pt_bytes = payload_json.as_bytes();
        let raw_len = 4 + pt_bytes.len();
        let padded_size = select_padded_bucket(raw_len);
        let padding_bytes = padded_size.saturating_sub(raw_len);

        let mut padded = Vec::with_capacity(padded_size);
        padded.extend_from_slice(&(pt_bytes.len() as u32).to_be_bytes());
        padded.extend_from_slice(pt_bytes);
        if padding_bytes > 0 {
            let mut pad = vec![0u8; padding_bytes];
            rand::thread_rng().fill_bytes(&mut pad);
            padded.extend_from_slice(&pad);
        }

        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce_hex = hex::encode(nonce_bytes);
        let aad = build_aad(2, clamped_ttl, padded_size, sender_address, payload_type, timestamp_ms);

        let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte AES-256-GCM key");
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(nonce, Payload { msg: &padded, aad: &aad })
            .expect("AES-256-GCM encryption");
        let ciphertext_b64 = BASE64.encode(&ct);

        let commitment = compute_frame_commitment(&aad, &nonce_hex, &ciphertext_b64);
        let frame_id = commitment[..24].to_string();

        Self {
            version: 2,
            frame_id,
            hop_ttl: clamped_ttl,
            padded_size,
            padding_bytes,
            sender_address: sender_address.to_string(),
            payload_type: payload_type.to_string(),
            payload_json: String::new(),
            encrypted: true,
            cipher: Some("aes-256-gcm".to_string()),
            nonce_hex: Some(nonce_hex),
            ciphertext_b64: Some(ciphertext_b64),
            timestamp_ms,
            integrity_hash: commitment,
        }
    }

    /// Authenticate and decrypt an AES-256-GCM garlic frame (v2).
    pub fn open_encrypted(&self, key: &[u8; 32]) -> Result<String, String> {
        self.verify()?;
        let nonce_hex = self
            .nonce_hex
            .as_deref()
            .ok_or_else(|| "Missing garlic nonce".to_string())?;
        let ct_b64 = self
            .ciphertext_b64
            .as_deref()
            .ok_or_else(|| "Missing garlic ciphertext".to_string())?;

        let nonce_vec = hex::decode(nonce_hex).map_err(|_| "Invalid nonce hex".to_string())?;
        if nonce_vec.len() != 12 {
            return Err("Invalid AES-256-GCM nonce length (expected 12 bytes)".to_string());
        }
        let ct = BASE64
            .decode(ct_b64)
            .map_err(|_| "Invalid ciphertext base64".to_string())?;
        let aad = build_aad(
            self.version,
            self.hop_ttl,
            self.padded_size,
            &self.sender_address,
            &self.payload_type,
            self.timestamp_ms,
        );

        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "Invalid AES-256-GCM key".to_string())?;
        let padded = cipher
            .decrypt(Nonce::from_slice(&nonce_vec), Payload { msg: &ct, aad: &aad })
            .map_err(|_| "AES-256-GCM authentication failed".to_string())?;
        if padded.len() != self.padded_size || padded.len() < 4 {
            return Err("Decrypted garlic frame size mismatch".to_string());
        }
        let pt_len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
        if 4 + pt_len > padded.len() {
            return Err("Corrupt garlic payload length prefix".to_string());
        }
        String::from_utf8(padded[4..4 + pt_len].to_vec())
            .map_err(|_| "Decrypted garlic payload is not valid UTF-8".to_string())
    }

    /// Structural & commitment verification (ciphertext authentication happens in open_encrypted).
    pub fn verify(&self) -> Result<(), String> {
        if self.version != 2 || !self.encrypted {
            return Err(format!("Unsupported or unencrypted garlic frame (version={}, encrypted={})", self.version, self.encrypted));
        }
        if self.cipher.as_deref() != Some("aes-256-gcm") {
            return Err("Unsupported garlic cipher (expected aes-256-gcm)".to_string());
        }
        if !self.payload_json.is_empty() {
            return Err("Encrypted garlic frame must not carry plaintext payload_json".to_string());
        }
        if self.hop_ttl == 0 || self.hop_ttl > MAX_GOSSIP_TTL {
            return Err(format!("Invalid garlic hop_ttl: {}", self.hop_ttl));
        }
        let nonce_hex = self
            .nonce_hex
            .as_deref()
            .ok_or_else(|| "Missing garlic nonce".to_string())?;
        let ct_b64 = self
            .ciphertext_b64
            .as_deref()
            .ok_or_else(|| "Missing garlic ciphertext".to_string())?;
        if nonce_hex.len() != 24 || hex::decode(nonce_hex).is_err() {
            return Err("Invalid 12-byte AES-256-GCM nonce hex".to_string());
        }
        let ct = BASE64
            .decode(ct_b64)
            .map_err(|_| "Invalid garlic ciphertext base64".to_string())?;
        // AES-256-GCM ciphertext = padded_size + 16-byte auth tag
        if ct.len() != self.padded_size + 16 {
            return Err("Encrypted garlic ciphertext size mismatch".to_string());
        }
        let aad = build_aad(
            self.version,
            self.hop_ttl,
            self.padded_size,
            &self.sender_address,
            &self.payload_type,
            self.timestamp_ms,
        );
        let expected = compute_frame_commitment(&aad, nonce_hex, ct_b64);
        if self.integrity_hash != expected {
            return Err("Garlic frame SHA3-256 commitment mismatch".to_string());
        }
        if self.frame_id != expected[..24] {
            return Err("Garlic frame ID mismatch".to_string());
        }
        Ok(())
    }

    /// Re-seal with decremented hop TTL using the hop key.
    pub fn decrement_hop(&self, key: &[u8; 32]) -> Result<Option<Self>, String> {
        if self.hop_ttl <= 1 {
            return Ok(None);
        }
        let plaintext = self.open_encrypted(key)?;
        Ok(Some(Self::seal_encrypted(
            key,
            &self.sender_address,
            &self.payload_type,
            &plaintext,
            self.hop_ttl - 1,
            self.timestamp_ms,
        )))
    }
}
