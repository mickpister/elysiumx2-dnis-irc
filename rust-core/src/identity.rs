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

// ---------------------------------------------------------------------------
// Unified root-key handoff: PKCS#8 / SPKI PEM parsing for the wizard keys/ dir.
// ---------------------------------------------------------------------------

pub const KEYS_PRIVATE_FILE: &str = "host_root_private_key.pem";
pub const KEYS_CERT_FILE: &str = "host_root_cert.pem";

fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for c in input.chars() {
        if c.is_whitespace() {
            continue;
        }
        if c == '=' {
            break;
        }
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            _ => return Err(format!("Invalid base64 character '{}' in PEM body", c)),
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        s.push(T[((n >> 18) & 63) as usize] as char);
        s.push(T[((n >> 12) & 63) as usize] as char);
        s.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        s.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    s
}

/// Decode the first PEM block; returns (label, der bytes).
pub fn decode_pem_block(pem: &str) -> Result<(String, Vec<u8>), String> {
    let text = pem.replace("\r\n", "\n");
    let begin = text.find("-----BEGIN ").ok_or("PEM block start not found")?;
    let after = &text[begin + 11..];
    let label_end = after.find("-----").ok_or("Malformed PEM header")?;
    let label = after[..label_end].trim().to_string();
    let body_start = begin + 11 + label_end + 5;
    let end_marker = format!("-----END {}", label);
    let end = text[body_start..]
        .find(&end_marker)
        .ok_or("PEM block end not found")?;
    let body = &text[body_start..body_start + end];
    Ok((label, b64_decode(body)?))
}

/// Read one DER TLV at pos: returns (tag, content_start, content_len, next_pos).
fn der_tlv(der: &[u8], pos: usize) -> Result<(u8, usize, usize, usize), String> {
    if pos + 2 > der.len() {
        return Err("Truncated DER".to_string());
    }
    let tag = der[pos];
    let first = der[pos + 1];
    let (len, start) = if first < 0x80 {
        (first as usize, pos + 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || pos + 2 + n > der.len() {
            return Err("Unsupported DER length".to_string());
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | der[pos + 2 + i] as usize;
        }
        (l, pos + 2 + n)
    };
    if start + len > der.len() {
        return Err("DER length exceeds buffer".to_string());
    }
    Ok((tag, start, len, start + len))
}

const OID_ED25519: [u8; 3] = [0x2b, 0x65, 0x70];

fn check_ed25519_alg(der: &[u8], pos: usize) -> Result<usize, String> {
    let (tag, start, _len, next) = der_tlv(der, pos)?;
    if tag != 0x30 {
        return Err("Expected AlgorithmIdentifier SEQUENCE".to_string());
    }
    let (otag, ostart, olen, _) = der_tlv(der, start)?;
    if otag != 0x06 || olen != 3 || der[ostart..ostart + 3] != OID_ED25519 {
        return Err("Key algorithm is not Ed25519 (OID 1.3.101.112)".to_string());
    }
    Ok(next)
}

/// Parse a PKCS#8 Ed25519 private key PEM ("BEGIN PRIVATE KEY").
pub fn parse_pkcs8_ed25519_private_pem(pem: &str) -> Result<SigningKey, String> {
    let (label, der) = decode_pem_block(pem)?;
    if label == "ENCRYPTED PRIVATE KEY" {
        return Err("Encrypted PKCS#8 private keys are not supported; store an unencrypted PKCS#8 PEM (chmod 600)".to_string());
    }
    if label != "PRIVATE KEY" {
        return Err(format!("Expected a PKCS#8 'PRIVATE KEY' PEM block, found '{}'", label));
    }
    let (tag, start, _, _) = der_tlv(&der, 0)?;
    if tag != 0x30 {
        return Err("PKCS#8 PrivateKeyInfo must be a SEQUENCE".to_string());
    }
    let (vtag, _, _, vnext) = der_tlv(&der, start)?;
    if vtag != 0x02 {
        return Err("PKCS#8 version INTEGER missing".to_string());
    }
    let alg_next = check_ed25519_alg(&der, vnext)?;
    let (ktag, kstart, klen, _) = der_tlv(&der, alg_next)?;
    if ktag != 0x04 {
        return Err("PKCS#8 privateKey OCTET STRING missing".to_string());
    }
    let inner = &der[kstart..kstart + klen];
    // CurvePrivateKey ::= OCTET STRING (32-byte seed)
    let (itag, istart, ilen, _) = der_tlv(inner, 0)?;
    let seed: &[u8] = if itag == 0x04 && ilen == 32 {
        &inner[istart..istart + 32]
    } else if klen == 32 {
        inner
    } else {
        return Err("Ed25519 PKCS#8 private key seed must be 32 bytes".to_string());
    };
    let arr: [u8; 32] = seed.try_into().map_err(|_| "Bad seed length".to_string())?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Extract the 32-byte Ed25519 public key from an SPKI ("BEGIN PUBLIC KEY")
/// or an X.509 certificate ("BEGIN CERTIFICATE") PEM.
pub fn parse_public_key_pem(pem: &str) -> Result<[u8; 32], String> {
    let (label, der) = decode_pem_block(pem)?;
    let spki_pos = match label.as_str() {
        "PUBLIC KEY" => 0usize,
        "CERTIFICATE" => {
            // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version?, serial, sigAlg, issuer, validity, subject, subjectPublicKeyInfo, ... }, ... }
            let (tag, cstart, _, _) = der_tlv(&der, 0)?;
            if tag != 0x30 {
                return Err("Certificate must be a SEQUENCE".to_string());
            }
            let (ttag, tstart, _, _) = der_tlv(&der, cstart)?;
            if ttag != 0x30 {
                return Err("tbsCertificate must be a SEQUENCE".to_string());
            }
            let mut p = tstart;
            let (t0, _, _, n0) = der_tlv(&der, p)?;
            if t0 == 0xa0 {
                p = n0; // explicit version
            }
            for _ in 0..5 {
                // serialNumber, signature, issuer, validity, subject
                let (_, _, _, n) = der_tlv(&der, p)?;
                p = n;
            }
            p
        }
        other => return Err(format!("Expected a PUBLIC KEY or CERTIFICATE PEM block, found '{}'", other)),
    };
    let (stag, sstart, _, _) = der_tlv(&der, spki_pos)?;
    if stag != 0x30 {
        return Err("SubjectPublicKeyInfo must be a SEQUENCE".to_string());
    }
    let bits_pos = check_ed25519_alg(&der, sstart)?;
    let (btag, bstart, blen, _) = der_tlv(&der, bits_pos)?;
    if btag != 0x03 || blen != 33 || der[bstart] != 0x00 {
        return Err("Ed25519 SPKI BIT STRING must hold 32 key bytes".to_string());
    }
    let arr: [u8; 32] = der[bstart + 1..bstart + 33].try_into().map_err(|_| "Bad key length".to_string())?;
    Ok(arr)
}

/// Encode an Ed25519 public key as an SPKI PEM certificate file.
pub fn ed25519_spki_pem(public_key: &[u8; 32]) -> String {
    let mut der: Vec<u8> = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    der.extend_from_slice(public_key);
    let b64 = b64_encode(&der);
    let mut out = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END PUBLIC KEY-----\n");
    out
}

fn write_private_file(path: &Path, contents: &str) -> Result<(), String> {
    fs::write(path, contents).map_err(|e| format!("Failed to write {}: {}", path.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn read_persisted(key_path: &Path) -> Result<HostIdentity, String> {
    let raw = fs::read_to_string(key_path).map_err(|e| format!("Failed to read host identity: {}", e))?;
    let persisted: PersistedIdentity =
        serde_json::from_str(&raw).map_err(|e| format!("Failed to parse host identity: {}", e))?;
    let secret_bytes =
        hex::decode(&persisted.secret_key_hex).map_err(|e| format!("Invalid secret key hex: {}", e))?;
    let secret_arr: [u8; 32] = secret_bytes
        .try_into()
        .map_err(|_| "Secret key must be 32 bytes".to_string())?;
    let signing_key = SigningKey::from_bytes(&secret_arr);
    verify_root_certificate(&persisted.certificate)?;
    if hex::encode(signing_key.verifying_key().to_bytes()) != persisted.certificate.public_key_hex {
        return Err("Root certificate public key does not match secret key".to_string());
    }
    Ok(HostIdentity {
        signing_key,
        certificate: persisted.certificate,
    })
}

fn persist_identity(state_dir: &Path, identity: &HostIdentity) -> Result<(), String> {
    let persisted = PersistedIdentity {
        secret_key_hex: hex::encode(identity.signing_key.to_bytes()),
        certificate: identity.certificate.clone(),
    };
    let serialized = serde_json::to_string_pretty(&persisted)
        .map_err(|e| format!("Failed to serialize host identity: {}", e))?;
    write_private_file(&state_dir.join("host_root_identity.json"), &serialized)
}

impl HostIdentity {
    /// Unified root-key handoff.
    ///
    /// keys/host_root_private_key.pem (written by the IRC wizard) is the
    /// authoritative root key. keys/host_root_cert.pem, when present, must carry
    /// the same Ed25519 public key (fail closed otherwise). If
    /// data/host_root_identity.json exists with a different key, startup is
    /// refused with a conflict error. When no PEM key exists, the persisted JSON
    /// identity is used or a fresh one is generated, and the public SPKI cert is
    /// exported to keys/host_root_cert.pem.
    pub fn load_with_keys_dir(
        state_dir: &Path,
        keys_dir: Option<&Path>,
        raw_label: &str,
    ) -> Result<Self, String> {
        fs::create_dir_all(state_dir).map_err(|e| format!("Failed to create state directory: {}", e))?;
        let json_path = state_dir.join("host_root_identity.json");
        let persisted = if json_path.exists() {
            Some(read_persisted(&json_path)?)
        } else {
            None
        };

        let Some(kdir) = keys_dir else {
            return match persisted {
                Some(p) => Ok(p),
                None => {
                    let id = Self::generate(raw_label);
                    persist_identity(state_dir, &id)?;
                    Ok(id)
                }
            };
        };

        let priv_path = kdir.join(KEYS_PRIVATE_FILE);
        let cert_path = kdir.join(KEYS_CERT_FILE);

        if priv_path.exists() {
            let pem = fs::read_to_string(&priv_path)
                .map_err(|e| format!("Failed to read {}: {}", priv_path.display(), e))?;
            let signing_key = parse_pkcs8_ed25519_private_pem(&pem)
                .map_err(|e| format!("{}: {}", priv_path.display(), e))?;
            let pub_bytes = signing_key.verifying_key().to_bytes();

            if cert_path.exists() {
                let cert_pem = fs::read_to_string(&cert_path)
                    .map_err(|e| format!("Failed to read {}: {}", cert_path.display(), e))?;
                let cert_pub = parse_public_key_pem(&cert_pem)
                    .map_err(|e| format!("{}: {}", cert_path.display(), e))?;
                if cert_pub != pub_bytes {
                    return Err(format!(
                        "ROOT_KEY_MISMATCH: {} public key {} does not match {} public key {} - refusing to start (fail closed)",
                        cert_path.display(),
                        hex::encode(cert_pub),
                        priv_path.display(),
                        hex::encode(pub_bytes)
                    ));
                }
            }

            if let Some(p) = persisted {
                if p.public_key_bytes() != pub_bytes {
                    return Err(format!(
                        "ROOT_KEY_CONFLICT: {} holds root public key {} but the wizard key {} holds {} - refusing to start. Reconcile them (keys/ is the wizard's authoritative root key).",
                        json_path.display(),
                        hex::encode(p.public_key_bytes()),
                        priv_path.display(),
                        hex::encode(pub_bytes)
                    ));
                }
                if !cert_path.exists() {
                    let _ = fs::create_dir_all(kdir);
                    let _ = fs::write(&cert_path, ed25519_spki_pem(&pub_bytes));
                }
                return Ok(p);
            }

            let identity = Self::from_signing_key(signing_key, raw_label, now_ms());
            persist_identity(state_dir, &identity)?;
            if !cert_path.exists() {
                fs::create_dir_all(kdir).map_err(|e| format!("Failed to create keys dir: {}", e))?;
                fs::write(&cert_path, ed25519_spki_pem(&pub_bytes))
                    .map_err(|e| format!("Failed to export root cert: {}", e))?;
            }
            return Ok(identity);
        }

        // No PEM private key in keys/.
        let identity = match persisted {
            Some(p) => p,
            None => {
                if cert_path.exists() {
                    return Err(format!(
                        "ROOT_KEY_MISSING: {} exists but {} is missing and no persisted identity exists - refusing to start with a fresh unrelated key",
                        cert_path.display(),
                        priv_path.display()
                    ));
                }
                let id = Self::generate(raw_label);
                persist_identity(state_dir, &id)?;
                id
            }
        };
        fs::create_dir_all(kdir).map_err(|e| format!("Failed to create keys dir: {}", e))?;
        if cert_path.exists() {
            let cert_pem = fs::read_to_string(&cert_path)
                .map_err(|e| format!("Failed to read {}: {}", cert_path.display(), e))?;
            let cert_pub = parse_public_key_pem(&cert_pem)
                .map_err(|e| format!("{}: {}", cert_path.display(), e))?;
            if cert_pub != identity.public_key_bytes() {
                return Err(format!(
                    "ROOT_KEY_MISMATCH: {} does not match the persisted root identity {} - refusing to start (fail closed)",
                    cert_path.display(),
                    json_path.display()
                ));
            }
        } else {
            fs::write(&cert_path, ed25519_spki_pem(&identity.public_key_bytes()))
                .map_err(|e| format!("Failed to export root cert: {}", e))?;
        }
        Ok(identity)
    }
}
