use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

pub const DEFAULT_GOSSIP_TTL: u8 = 6;
pub const MAX_GOSSIP_TTL: u8 = 12;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GarlicFrame {
    pub version: u8,
    pub frame_id: String,
    pub hop_ttl: u8,
    pub padded_size: usize,
    pub padding_bytes: usize,
    pub sender_address: String,
    pub payload_type: String,
    pub payload_json: String,
    pub timestamp_ms: u64,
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

fn compute_integrity_hash(
    version: u8,
    hop_ttl: u8,
    padded_size: usize,
    sender_address: &str,
    payload_type: &str,
    payload_json: &str,
    timestamp_ms: u64,
) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(b"elysium-irc-garlic-frame-v1:");
    hasher.update([version, hop_ttl]);
    hasher.update((padded_size as u64).to_be_bytes());
    hasher.update(sender_address.as_bytes());
    hasher.update(b"|");
    hasher.update(payload_type.as_bytes());
    hasher.update(b"|");
    hasher.update(payload_json.as_bytes());
    hasher.update(b"|");
    hasher.update(timestamp_ms.to_be_bytes());
    hex::encode(hasher.finalize())
}

impl GarlicFrame {
    pub fn seal(
        sender_address: &str,
        payload_type: &str,
        payload_json: String,
        hop_ttl: u8,
        timestamp_ms: u64,
    ) -> Self {
        let clamped_ttl = hop_ttl.clamp(1, MAX_GOSSIP_TTL);
        let raw_len = sender_address.len() + payload_type.len() + payload_json.len() + 128;
        let padded_size = select_padded_bucket(raw_len);
        let padding_bytes = padded_size.saturating_sub(raw_len);
        let integrity_hash = compute_integrity_hash(
            1,
            clamped_ttl,
            padded_size,
            sender_address,
            payload_type,
            &payload_json,
            timestamp_ms,
        );
        let frame_id = integrity_hash[..24].to_string();

        Self {
            version: 1,
            frame_id,
            hop_ttl: clamped_ttl,
            padded_size,
            padding_bytes,
            sender_address: sender_address.to_string(),
            payload_type: payload_type.to_string(),
            payload_json,
            timestamp_ms,
            integrity_hash,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("Unsupported garlic frame version: {}", self.version));
        }
        if self.hop_ttl == 0 || self.hop_ttl > MAX_GOSSIP_TTL {
            return Err(format!("Invalid garlic hop_ttl: {}", self.hop_ttl));
        }
        let expected = compute_integrity_hash(
            self.version,
            self.hop_ttl,
            self.padded_size,
            &self.sender_address,
            &self.payload_type,
            &self.payload_json,
            self.timestamp_ms,
        );
        if self.integrity_hash != expected {
            return Err("Garlic frame SHA3-256 integrity hash mismatch".to_string());
        }
        if self.frame_id != expected[..24] {
            return Err("Garlic frame ID mismatch".to_string());
        }
        Ok(())
    }

    pub fn decrement_hop(&self) -> Option<Self> {
        if self.hop_ttl <= 1 {
            return None;
        }
        Some(Self::seal(
            &self.sender_address,
            &self.payload_type,
            self.payload_json.clone(),
            self.hop_ttl - 1,
            self.timestamp_ms,
        ))
    }
}
