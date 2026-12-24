use dnis_irc_core::engine::{IrcEngine, ModerationRequest};
use dnis_irc_core::identity::{
    ed25519_spki_pem, parse_pkcs8_ed25519_private_pem, parse_public_key_pem, HostIdentity,
};
use dnis_irc_core::rpc::{handle_rpc_request, RpcRequest};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_container(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "elysium-irc-int-{}-{}-{}",
        name,
        dnis_irc_core::identity::now_ms(),
        rand::random::<u32>()
    ));
    fs::create_dir_all(dir.join("keys")).unwrap();
    fs::create_dir_all(dir.join("data")).unwrap();
    dir
}

fn openssl(args: &[&str]) {
    let out = Command::new("openssl").args(args).output().expect("openssl available");
    assert!(out.status.success(), "openssl {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
}

fn core_info(data: &Path, label: &str) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_dnis-irc-core"))
        .args(["--state-dir", data.to_str().unwrap(), "--label", label, "--info"])
        .output()
        .unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

#[test]
fn wizard_pem_key_in_keys_dir_becomes_core_identity_and_address() {
    let c = temp_container("pem-handoff");
    let priv_path = c.join("keys/host_root_private_key.pem");
    let cert_path = c.join("keys/host_root_cert.pem");
    openssl(&["genpkey", "-algorithm", "ed25519", "-out", priv_path.to_str().unwrap()]);
    openssl(&["pkey", "-in", priv_path.to_str().unwrap(), "-pubout", "-out", cert_path.to_str().unwrap()]);

    let pem = fs::read_to_string(&priv_path).unwrap();
    let sk = parse_pkcs8_ed25519_private_pem(&pem).unwrap();
    let expected = HostIdentity::from_signing_key(sk, "wizardhub", 0);
    let cert_pub = parse_public_key_pem(&fs::read_to_string(&cert_path).unwrap()).unwrap();
    assert_eq!(hex::encode(cert_pub), expected.certificate.public_key_hex);

    let (ok, text) = core_info(&c.join("data"), "wizardhub");
    assert!(ok, "{}", text);
    assert!(text.contains(&expected.certificate.public_key_hex), "{}", text);
    assert!(text.contains(&expected.certificate.address), "{}", text);

    // Exported SPKI round trips.
    let exported = ed25519_spki_pem(&cert_pub);
    assert_eq!(parse_public_key_pem(&exported).unwrap(), cert_pub);
    let _ = fs::remove_dir_all(&c);
}

#[test]
fn x509_root_cert_is_accepted_when_it_matches() {
    let c = temp_container("x509");
    let priv_path = c.join("keys/host_root_private_key.pem");
    let cert_path = c.join("keys/host_root_cert.pem");
    openssl(&["genpkey", "-algorithm", "ed25519", "-out", priv_path.to_str().unwrap()]);
    openssl(&["req", "-new", "-x509", "-key", priv_path.to_str().unwrap(), "-subj", "/CN=irc", "-out", cert_path.to_str().unwrap()]);
    let sk = parse_pkcs8_ed25519_private_pem(&fs::read_to_string(&priv_path).unwrap()).unwrap();
    let expected = HostIdentity::from_signing_key(sk, "xhub", 0);
    let (ok, text) = core_info(&c.join("data"), "xhub");
    assert!(ok, "{}", text);
    assert!(text.contains(&expected.certificate.address), "{}", text);
    let _ = fs::remove_dir_all(&c);
}

#[test]
fn cert_mismatch_and_persisted_conflict_fail_closed() {
    let c = temp_container("conflict");
    let priv_path = c.join("keys/host_root_private_key.pem");
    let cert_path = c.join("keys/host_root_cert.pem");
    openssl(&["genpkey", "-algorithm", "ed25519", "-out", priv_path.to_str().unwrap()]);
    let (ok, _) = core_info(&c.join("data"), "chub");
    assert!(ok);
    let persisted_before = fs::read_to_string(c.join("data/host_root_identity.json")).unwrap();

    // Mismatch: cert from another key.
    let other = c.join("other.pem");
    openssl(&["genpkey", "-algorithm", "ed25519", "-out", other.to_str().unwrap()]);
    openssl(&["pkey", "-in", other.to_str().unwrap(), "-pubout", "-out", cert_path.to_str().unwrap()]);
    let (ok, text) = core_info(&c.join("data"), "chub");
    assert!(!ok);
    assert!(text.contains("ROOT_KEY_MISMATCH"), "{}", text);

    // Conflict: persisted JSON identity differs from keys/ private key, no cert.
    fs::remove_file(&cert_path).unwrap();
    fs::copy(&other, &priv_path).unwrap();
    let (ok, text) = core_info(&c.join("data"), "chub");
    assert!(!ok);
    assert!(text.contains("ROOT_KEY_CONFLICT"), "{}", text);
    assert_eq!(persisted_before, fs::read_to_string(c.join("data/host_root_identity.json")).unwrap());
    let _ = fs::remove_dir_all(&c);
}

#[test]
fn generated_identity_exports_public_cert_to_keys_dir() {
    let c = temp_container("export");
    let (ok, text) = core_info(&c.join("data"), "genhub");
    assert!(ok, "{}", text);
    let cert = fs::read_to_string(c.join("keys/host_root_cert.pem")).unwrap();
    assert!(cert.contains("BEGIN PUBLIC KEY"));
    let pubkey = parse_public_key_pem(&cert).unwrap();
    assert!(text.contains(&hex::encode(pubkey)));
    let _ = fs::remove_dir_all(&c);
}

#[test]
fn container_manifest_label_and_host_address_are_honoured_and_mismatch_fails_closed() {
    let c = temp_container("manifest");
    let priv_path = c.join("keys/host_root_private_key.pem");
    openssl(&["genpkey", "-algorithm", "ed25519", "-out", priv_path.to_str().unwrap()]);
    fs::write(
        c.join("container.json"),
        r#"{"schema":"elysiumx2-dnis-irc-container/1","label":"manifesthub","hostAddress":"elysium-irc://manifesthub.<assigned-on-first-start>","port":17780,"autoRecovery":false}"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_dnis-irc-core"))
        .args(["--state-dir", c.join("data").to_str().unwrap(), "--info"])
        .env_remove("DNIS_IRC_LABEL")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let sk = parse_pkcs8_ed25519_private_pem(&fs::read_to_string(&priv_path).unwrap()).unwrap();
    let expected = HostIdentity::from_signing_key(sk, "manifesthub", 0);
    let manifest: serde_json::Value = serde_json::from_str(&fs::read_to_string(c.join("container.json")).unwrap()).unwrap();
    assert_eq!(manifest["hostAddress"].as_str().unwrap(), expected.certificate.address);

    fs::write(
        c.join("container.json"),
        r#"{"label":"manifesthub","hostAddress":"elysium-irc://manifesthub.11111111111111","port":17780}"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_dnis-irc-core"))
        .args(["--state-dir", c.join("data").to_str().unwrap(), "--info"])
        .env_remove("DNIS_IRC_LABEL")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("does not match the canonical root-key address"));
    let _ = fs::remove_dir_all(&c);
}

fn engine_in(dir: &Path) -> IrcEngine {
    let id = HostIdentity::load_or_generate(dir, "enghub").unwrap();
    IrcEngine::new(id, Some(dir))
}

#[test]
fn host_challenge_is_single_use_and_signing_oracle_is_locked_down() {
    let dir = temp_container("challenge").join("data");
    let mut e = engine_in(&dir);
    let (nonce, _, ttl) = e.issue_host_challenge();
    assert_eq!(ttl, 60_000);

    // Oracle refuses arbitrary payloads and unissued challenges.
    assert!(e.sign_issued_host_challenge("ELYSIUM-IRC-MOD|v1|ban|anything").is_err());

    let sig = e.sign_issued_host_challenge(&nonce).unwrap();
    // A bad signature consumes the nonce too.
    let (n2, _, _) = e.issue_host_challenge();
    assert!(e.verify_issued_host_challenge(&n2, &"00".repeat(64)).is_err());
    let sig2 = e.sign_challenge_as_host(&n2);
    let err = e.verify_issued_host_challenge(&n2, &sig2).unwrap_err();
    assert_eq!(err.code, "CHALLENGE_REPLAYED");

    e.verify_issued_host_challenge(&nonce, &sig).unwrap();
    let replay = e.verify_issued_host_challenge(&nonce, &sig).unwrap_err();
    assert_eq!(replay.code, "CHALLENGE_REPLAYED");

    // Client-chosen challenge never issued by the server is rejected even if correctly signed.
    let forged_sig = e.sign_challenge_as_host("client-chosen");
    let err = e.verify_issued_host_challenge("client-chosen", &forged_sig).unwrap_err();
    assert_eq!(err.code, "CHALLENGE_UNKNOWN");

    // Expired nonce.
    let (n3, _, _) = e.issue_host_challenge();
    let sig3 = e.sign_issued_host_challenge(&n3).unwrap();
    e.expire_host_challenge_for_test(&n3);
    let err = e.verify_issued_host_challenge(&n3, &sig3).unwrap_err();
    assert_eq!(err.code, "CHALLENGE_EXPIRED");
    let _ = fs::remove_dir_all(dir.parent().unwrap());
}

fn host_moderate(e: &mut IrcEngine, action: &str, channel: Option<&str>, target: Option<&str>, topic: Option<&str>) -> Result<String, String> {
    let unsigned = ModerationRequest {
        action: action.to_string(),
        channel: channel.map(|s| s.to_string()),
        target: target.map(|s| s.to_string()),
        message_id: None,
        topic: topic.map(|s| s.to_string()),
        reason: None,
        nonce: format!("n-{}-{}", dnis_irc_core::identity::now_ms(), rand::random::<u64>()),
        timestamp_ms: dnis_irc_core::identity::now_ms(),
        signer_pubkey_hex: String::new(),
        signature_hex: String::new(),
    };
    let signed = e.sign_moderation_as_host(unsigned);
    e.apply_moderation(signed).map(|r| r.summary).map_err(|e| e.code)
}

#[test]
fn banned_and_muted_users_cannot_react_and_locked_topic_blocks_set_topic() {
    let dir = temp_container("moderation").join("data");
    let mut e = engine_in(&dir);
    e.join_user("alice", false).unwrap();
    e.join_user("bob", false).unwrap();
    let (msg, _) = e.send_message("#general", "alice", "hello", false).unwrap();

    e.toggle_reaction("#general", &msg.id, "bob", "🔥").unwrap();
    host_moderate(&mut e, "mute", None, Some("bob"), None).unwrap();
    assert_eq!(e.toggle_reaction("#general", &msg.id, "bob", "👍").unwrap_err().code, "USER_MUTED");
    host_moderate(&mut e, "ban", None, Some("alice"), None).unwrap();
    assert_eq!(e.toggle_reaction("#general", &msg.id, "alice", "👍").unwrap_err().code, "USER_BANNED");

    host_moderate(&mut e, "set_topic", Some("#general"), None, Some("open topic")).unwrap();
    host_moderate(&mut e, "topic_lock", Some("#general"), None, None).unwrap();
    assert_eq!(
        host_moderate(&mut e, "set_topic", Some("#general"), None, Some("sneaky change")).unwrap_err(),
        "TOPIC_LOCKED"
    );
    assert_eq!(e.get_channel("#general").unwrap().topic, "open topic");
    host_moderate(&mut e, "topic_unlock", Some("#general"), None, None).unwrap();
    host_moderate(&mut e, "set_topic", Some("#general"), None, Some("after unlock")).unwrap();
    assert_eq!(e.get_channel("#general").unwrap().topic, "after unlock");

    // Sole admin invariant still holds.
    assert_eq!(host_moderate(&mut e, "addadmin", None, Some("bob"), None).unwrap_err(), "SUBORDINATE_ADMIN_FORBIDDEN");
    let _ = fs::remove_dir_all(dir.parent().unwrap());
}

fn total_messages(e: &IrcEngine) -> usize {
    e.list_channels().iter().map(|c| c.message_count).sum()
}

#[test]
fn manual_snapshot_with_auto_recovery_off_survives_restart_and_is_not_wiped_by_toggle_on() {
    let dir = temp_container("manual-snap").join("data");
    {
        let mut e = engine_in(&dir);
        assert!(!e.auto_recovery_enabled());
        e.send_message("#general", "alice", "saved message one", false).unwrap();
        e.send_message("#general", "bob", "saved message two", false).unwrap();
        e.save_snapshot_manual().unwrap();
    }
    let snap_before = fs::read(dir.join("chat-snapshot.json")).unwrap();
    {
        let mut e = engine_in(&dir);
        let st = e.recovery_status();
        assert!(!st.auto_recovery);
        assert!(st.saved_snapshot_available, "manual snapshot must be reported as available");
        assert!(st.saved_snapshot_available_camel);
        assert_eq!(st.saved_snapshot_message_count, 2);
        assert!(!st.restored_from_snapshot);
        assert_eq!(total_messages(&e), 0, "Auto-Recovery OFF must not auto-load");

        // Toggle Auto-Recovery ON with empty live chat: restore instead of overwriting.
        let st = e.set_auto_recovery(true).unwrap();
        assert!(st.auto_recovery);
        assert_eq!(total_messages(&e), 2, "toggling ON must not wipe the saved snapshot");
        assert!(st.restored_from_snapshot);
    }
    let _ = snap_before;

    // Restart with Auto-Recovery OFF again, then restore manually.
    let dir2 = temp_container("manual-restore").join("data");
    {
        let mut e = engine_in(&dir2);
        e.send_message("#general", "alice", "manual restore me", false).unwrap();
        e.save_snapshot_manual().unwrap();
    }
    {
        let mut e = engine_in(&dir2);
        assert_eq!(total_messages(&e), 0);
        let st = e.restore_saved_snapshot().unwrap();
        assert!(st.restored_from_snapshot);
        assert_eq!(total_messages(&e), 1);
        assert!(!st.saved_snapshot_available);
        assert!(!e.auto_recovery_enabled(), "manual restore keeps volatile mode");
    }
    let _ = fs::remove_dir_all(dir.parent().unwrap());
    let _ = fs::remove_dir_all(dir2.parent().unwrap());
}

#[test]
fn dnis_service_descriptor_reports_canonical_identity() {
    let dir = temp_container("descriptor").join("data");
    let mut e = engine_in(&dir);
    let req = RpcRequest {
        id: serde_json::json!(1),
        method: "get_dnis_service".to_string(),
        params: serde_json::json!({ "port": 17780 }),
    };
    let resp = handle_rpc_request(&mut e, req);
    let d = resp.result.unwrap();
    assert_eq!(d["service"], "irc");
    assert_eq!(d["protocol"], "elysium-irc");
    assert_eq!(d["hostAddress"], e.certificate().address);
    assert_eq!(d["rootPublicKeyHex"], e.certificate().public_key_hex);
    assert_eq!(d["port"], 17780);
    assert_eq!(d["status"], "online");
    assert_eq!(d["soleAdminEnforced"], true);
    let _ = fs::remove_dir_all(dir.parent().unwrap());
}
