use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const ROOT_CERT_VERSION: u32 = 1;
pub const DNIS_IRC_SCHEME: &str = "elysium-irc://";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootCertificate {
    pub version: u32,
    pub label: String,
    pub base58_id: String,
    pub address: String,
    pub public_key_hex: String,
    pub cert_fingerprint_sha3_256: String,
    pub issued_at_ms: u64,
    pub self_signature_hex: String,
    pub sole_admin_invariant: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedIdentity {
    secret_key_hex: String,
    certificate: RootCertificate,
}

#[derive(Debug, Clone)]
pub struct HostIdentity {
    signing_key: SigningKey,
    pub certificate: RootCertificate,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn sanitize_label(raw: &str) -> String {
    let cleaned: String = raw
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
        .take(32)
        .collect();
    let trimmed = cleaned.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "elysium-hub".to_string()
    } else {
        trimmed
    }
}

pub fn derive_base58_id(public_key_bytes: &[u8; 32], label: &str) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(b"elysium-irc-address-v1:");
    hasher.update(public_key_bytes);
    hasher.update(b":");
    hasher.update(label.as_bytes());
    let digest = hasher.finalize();
    let encoded = bs58::encode(digest).into_string();
    encoded.chars().take(14).collect()
}

pub fn derive_cert_fingerprint(public_key_bytes: &[u8; 32]) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(b"elysium-irc-root-cert-v1:");
    hasher.update(public_key_bytes);
    hex::encode(hasher.finalize())
}

fn canonical_cert_payload(
    version: u32,
    label: &str,
    base58_id: &str,
    address: &str,
    public_key_hex: &str,
    cert_fingerprint_sha3_256: &str,
    issued_at_ms: u64,
    sole_admin_invariant: &str,
) -> Vec<u8> {
    format!(
        "ELYSIUM-IRC-ROOT-CERT|v{}|{}|{}|{}|{}|{}|{}|{}",
        version,
        label,
        base58_id,
        address,
        public_key_hex,
        cert_fingerprint_sha3_256,
        issued_at_ms,
        sole_admin_invariant
    )
    .into_bytes()
}

impl HostIdentity {
    pub fn generate(raw_label: &str) -> Self {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        Self::from_signing_key(signing_key, raw_label, now_ms())
    }

    pub fn from_signing_key(signing_key: SigningKey, raw_label: &str, issued_at_ms: u64) -> Self {
        let label = sanitize_label(raw_label);
        let verifying_key = signing_key.verifying_key();
        let pub_bytes = verifying_key.to_bytes();
        let base58_id = derive_base58_id(&pub_bytes, &label);
        let address = format!("{}{}.{}", DNIS_IRC_SCHEME, label, base58_id);
        let public_key_hex = hex::encode(pub_bytes);
        let cert_fingerprint_sha3_256 = derive_cert_fingerprint(&pub_bytes);
        let sole_admin_invariant =
            "SOLE_ROOT_CERT_HOST_ONLY:NO_SUBORDINATE_ADMINS".to_string();

        let payload = canonical_cert_payload(
            ROOT_CERT_VERSION,
            &label,
            &base58_id,
            &address,
            &public_key_hex,
            &cert_fingerprint_sha3_256,
            issued_at_ms,
            &sole_admin_invariant,
        );
        let sig = signing_key.sign(&payload);

        let certificate = RootCertificate {
            version: ROOT_CERT_VERSION,
            label,
            base58_id,
            address,
            public_key_hex,
            cert_fingerprint_sha3_256,
            issued_at_ms,
            self_signature_hex: hex::encode(sig.to_bytes()),
            sole_admin_invariant,
        };

        Self {
            signing_key,
            certificate,
        }
    }

    pub fn load_or_generate(state_dir: &Path, raw_label: &str) -> Result<Self, String> {
        fs::create_dir_all(state_dir)
            .map_err(|e| format!("Failed to create state directory: {}", e))?;
        let key_path = state_dir.join("host_root_identity.json");
        if key_path.exists() {
            let raw = fs::read_to_string(&key_path)
                .map_err(|e| format!("Failed to read host identity: {}", e))?;
            let persisted: PersistedIdentity = serde_json::from_str(&raw)
                .map_err(|e| format!("Failed to parse host identity: {}", e))?;
            let secret_bytes = hex::decode(&persisted.secret_key_hex)
                .map_err(|e| format!("Invalid secret key hex: {}", e))?;
            let secret_arr: [u8; 32] = secret_bytes
                .try_into()
                .map_err(|_| "Secret key must be 32 bytes".to_string())?;
            let signing_key = SigningKey::from_bytes(&secret_arr);
            verify_root_certificate(&persisted.certificate)?;
            if hex::encode(signing_key.verifying_key().to_bytes())
                != persisted.certificate.public_key_hex
            {
                return Err("Root certificate public key does not match secret key".to_string());
            }
            return Ok(Self {
                signing_key,
                certificate: persisted.certificate,
            });
        }

        let identity = Self::generate(raw_label);
        let persisted = PersistedIdentity {
            secret_key_hex: hex::encode(identity.signing_key.to_bytes()),
            certificate: identity.certificate.clone(),
        };
        let serialized = serde_json::to_string_pretty(&persisted)
            .map_err(|e| format!("Failed to serialize host identity: {}", e))?;
        fs::write(&key_path, serialized)
            .map_err(|e| format!("Failed to write host identity: {}", e))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        }

        Ok(identity)
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn sign_bytes(&self, message: &[u8]) -> String {
        let sig = self.signing_key.sign(message);
        hex::encode(sig.to_bytes())
    }
}

pub fn verify_root_certificate(cert: &RootCertificate) -> Result<(), String> {
    if cert.version != ROOT_CERT_VERSION {
        return Err(format!("Unsupported root cert version: {}", cert.version));
    }
    let pub_bytes = hex::decode(&cert.public_key_hex)
        .map_err(|_| "Invalid public_key_hex".to_string())?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| "Public key must be 32 bytes".to_string())?;
    let verifying_key = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|_| "Invalid Ed25519 verifying key".to_string())?;

    let expected_id = derive_base58_id(&pub_arr, &cert.label);
    if cert.base58_id != expected_id {
        return Err("Root certificate base58_id mismatch".to_string());
    }
    let expected_addr = format!("{}{}.{}", DNIS_IRC_SCHEME, cert.label, cert.base58_id);
    if cert.address != expected_addr {
        return Err("Root certificate address mismatch".to_string());
    }
    let expected_fp = derive_cert_fingerprint(&pub_arr);
    if cert.cert_fingerprint_sha3_256 != expected_fp {
        return Err("Root certificate SHA3-256 fingerprint mismatch".to_string());
    }

    let sig_bytes = hex::decode(&cert.self_signature_hex)
        .map_err(|_| "Invalid self_signature_hex".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Signature must be 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);

    let payload = canonical_cert_payload(
        cert.version,
        &cert.label,
        &cert.base58_id,
        &cert.address,
        &cert.public_key_hex,
        &cert.cert_fingerprint_sha3_256,
        cert.issued_at_ms,
        &cert.sole_admin_invariant,
    );

    verifying_key
        .verify(&payload, &signature)
        .map_err(|_| "Root certificate self-signature verification failed".to_string())
}

pub fn verify_ed25519_signature(
    public_key_bytes: &[u8; 32],
    message: &[u8],
    signature_hex: &str,
) -> Result<(), String> {
    let verifying_key = VerifyingKey::from_bytes(public_key_bytes)
        .map_err(|_| "Invalid Ed25519 public key".to_string())?;
    let sig_bytes = hex::decode(signature_hex)
        .map_err(|_| "Invalid signature hex".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Ed25519 signature must be 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify(message, &signature)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}
