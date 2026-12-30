use dnis_irc_core::engine::{
    canonical_moderation_payload, is_forbidden_admin_action, IrcEngine, ModerationRequest,
};
use dnis_irc_core::garlic::{GarlicFrame, DEFAULT_GOSSIP_TTL};
use dnis_irc_core::identity::{now_ms, verify_root_certificate, HostIdentity};
use dnis_irc_core::rpc::{handle_rpc_request, RpcRequest};
use serde_json::json;
use std::fs;
use std::path::PathBuf;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "elysium-irc-test-{}-{}-{}",
        name,
        now_ms(),
        rand::random::<u32>()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn root_certificate_generation_and_verification() {
    let id = HostIdentity::generate("My Sovereign Hub!");
    let cert = &id.certificate;
    assert_eq!(cert.label, "mysovereignhub");
    assert_eq!(cert.base58_id.len(), 14);
    assert!(cert.address.starts_with("elysium-irc://mysovereignhub."));
    assert_eq!(cert.public_key_hex.len(), 64);
    assert_eq!(cert.cert_fingerprint_sha3_256.len(), 64);
    assert!(verify_root_certificate(cert).is_ok());

    // Tampering with label or address must fail verification
    let mut tampered = cert.clone();
    tampered.label = "evil".to_string();
    assert!(verify_root_certificate(&tampered).is_err());
}

#[test]
fn root_identity_persists_and_reloads() {
    let dir = temp_dir("persist-id");
    let first = HostIdentity::load_or_generate(&dir, "alpha").unwrap();
    let second = HostIdentity::load_or_generate(&dir, "ignored-on-reload").unwrap();
    assert_eq!(first.certificate, second.certificate);
    assert_eq!(first.public_key_bytes(), second.public_key_bytes());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn subordinate_admin_commands_cryptographically_rejected_even_when_host_signed() {
    let id = HostIdentity::generate("rootnode");
    let mut engine = IrcEngine::new(id, None);
    engine.join_user("alice", false).unwrap();

    let forbidden = [
        "op",
        "deop",
        "addadmin",
        "add_admin",
        "promote",
        "grant",
        "setadmin",
        "subadmin",
        "delegate",
        "mod",
        "addmod",
        "halfop",
        "superop",
        "oper",
    ];

    for (idx, cmd) in forbidden.iter().enumerate() {
        assert!(is_forbidden_admin_action(cmd), "{} must be forbidden", cmd);

        // Even if the host root admin signs the moderation request, protocol rejects it
        let req = engine.sign_moderation_as_host(ModerationRequest {
            action: cmd.to_string(),
            channel: Some("#general".to_string()),
            target: Some("alice".to_string()),
            message_id: None,
            topic: None,
            reason: None,
            nonce: format!("forbid-{}", idx),
            timestamp_ms: now_ms(),
            signer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        });
        let err = engine.apply_moderation(req).unwrap_err();
        assert_eq!(err.code, "SUBORDINATE_ADMIN_FORBIDDEN");
        assert!(err.message.contains("social-engineering"));
    }

    // Slash commands inside chat messages are also rejected
    for slash in ["/op alice", "/addadmin alice", "/promote alice", "/grant alice"] {
        let err = engine
            .send_message("#general", "alice", slash, false)
            .unwrap_err();
        assert_eq!(err.code, "SUBORDINATE_ADMIN_FORBIDDEN");
    }

    // Confirm alice NEVER has host root admin flag
    let users = engine.list_users();
    let admin_count = users.iter().filter(|u| u.is_host_root_admin).count();
    assert_eq!(admin_count, 1);
    assert!(!users.iter().find(|u| u.nick == "alice").unwrap().is_host_root_admin);
}

#[test]
fn moderation_requires_valid_root_cert_signature_and_blocks_forgeries_and_replays() {
    let host_id = HostIdentity::generate("citadel");
    let attacker_id = HostIdentity::generate("attacker");
    let mut engine = IrcEngine::new(host_id, None);
    engine.join_user("bob", false).unwrap();

    // 1. Attacker signs with their own Ed25519 key -> rejected
    let mut forged = ModerationRequest {
        action: "kick".to_string(),
        channel: Some("#general".to_string()),
        target: Some("bob".to_string()),
        message_id: None,
        topic: None,
        reason: Some("hijack".to_string()),
        nonce: "n-attacker-1".to_string(),
        timestamp_ms: now_ms(),
        signer_pubkey_hex: hex::encode(attacker_id.public_key_bytes()),
        signature_hex: String::new(),
    };
    let payload = canonical_moderation_payload(&forged);
    forged.signature_hex = attacker_id.sign_bytes(&payload);
    let err = engine.apply_moderation(forged).unwrap_err();
    assert_eq!(err.code, "UNAUTHORIZED_NOT_ROOT_ADMIN");

    // 2. Spoofed host pubkey with invalid signature -> rejected
    let spoofed = ModerationRequest {
        action: "kick".to_string(),
        channel: Some("#general".to_string()),
        target: Some("bob".to_string()),
        message_id: None,
        topic: None,
        reason: None,
        nonce: "n-spoof-1".to_string(),
        timestamp_ms: now_ms(),
        signer_pubkey_hex: hex::encode(engine.host_admin_pubkey()),
        signature_hex: "00".repeat(64),
    };
    let err = engine.apply_moderation(spoofed).unwrap_err();
    assert_eq!(err.code, "INVALID_SIGNATURE");

    // 3. Expired timestamp -> rejected
    let expired = engine.sign_moderation_as_host(ModerationRequest {
        action: "mute".to_string(),
        channel: Some("#general".to_string()),
        target: Some("bob".to_string()),
        message_id: None,
        topic: None,
        reason: None,
        nonce: "n-expired-1".to_string(),
        timestamp_ms: now_ms().saturating_sub(120_000),
        signer_pubkey_hex: String::new(),
        signature_hex: String::new(),
    });
    let err = engine.apply_moderation(expired).unwrap_err();
    assert_eq!(err.code, "EXPIRED_SIGNATURE");

    // 4. Valid host-signed mute succeeds
    let valid_mute = engine.sign_moderation_as_host(ModerationRequest {
        action: "mute".to_string(),
        channel: Some("#general".to_string()),
        target: Some("bob".to_string()),
        message_id: None,
        topic: None,
        reason: Some("spam".to_string()),
        nonce: "n-valid-1".to_string(),
        timestamp_ms: now_ms(),
        signer_pubkey_hex: String::new(),
        signature_hex: String::new(),
    });
    let res = engine.apply_moderation(valid_mute.clone()).unwrap();
    assert!(res.verified_root_admin);
    assert!(res.garlic_frame.verify().is_ok());

    // Muted user cannot send
    let err = engine
        .send_message("#general", "bob", "hello?", false)
        .unwrap_err();
    assert_eq!(err.code, "USER_MUTED");

    // 5. Replaying the exact same valid signed request -> REPLAY_DETECTED
    let err = engine.apply_moderation(valid_mute).unwrap_err();
    assert_eq!(err.code, "REPLAY_DETECTED");
}

#[test]
fn host_moderation_lifecycle_channels_messages_ban_and_topic() {
    let id = HostIdentity::generate("relay");
    let mut engine = IrcEngine::new(id, None);
    engine.join_user("carol", false).unwrap();

    // Create channel
    let create_req = engine.sign_moderation_as_host(ModerationRequest {
        action: "channel_create".to_string(),
        channel: Some("#dev".to_string()),
        target: None,
        message_id: None,
        topic: Some("Rust & Node dev".to_string()),
        reason: None,
        nonce: "lc-1".to_string(),
        timestamp_ms: now_ms(),
        signer_pubkey_hex: String::new(),
        signature_hex: String::new(),
    });
    engine.apply_moderation(create_req).unwrap();
    assert!(engine.get_channel("#dev").is_ok());

    // Send message & delete it as host
    let (msg, frame) = engine
        .send_message("#dev", "carol", "Check https://example.com 🚀", false)
        .unwrap();
    assert!(frame.verify().is_ok());

    let del_req = engine.sign_moderation_as_host(ModerationRequest {
        action: "message_delete".to_string(),
        channel: Some("#dev".to_string()),
        target: None,
        message_id: Some(msg.id.clone()),
        topic: None,
        reason: None,
        nonce: "lc-2".to_string(),
        timestamp_ms: now_ms(),
        signer_pubkey_hex: String::new(),
        signature_hex: String::new(),
    });
    engine.apply_moderation(del_req).unwrap();
    let ch = engine.get_channel("#dev").unwrap();
    assert!(ch.messages.iter().find(|m| m.id == msg.id).unwrap().deleted);

    // Ban carol
    let ban_req = engine.sign_moderation_as_host(ModerationRequest {
        action: "ban".to_string(),
        channel: None,
        target: Some("carol".to_string()),
        message_id: None,
        topic: None,
        reason: Some("abuse".to_string()),
        nonce: "lc-3".to_string(),
        timestamp_ms: now_ms(),
        signer_pubkey_hex: String::new(),
        signature_hex: String::new(),
    });
    engine.apply_moderation(ban_req).unwrap();
    assert_eq!(engine.join_user("carol", false).unwrap_err().code, "USER_BANNED");
}

#[test]
fn garlic_frame_padding_integrity_and_hop_decrement() {
    let key = [0x42u8; 32];
    let wrong_key = [0x24u8; 32];
    let frame = GarlicFrame::seal_encrypted(
        &key,
        "elysium-irc://hub.123456789abcde",
        "chat",
        r#"{"body":"hello"}"#,
        DEFAULT_GOSSIP_TTL,
        now_ms(),
    );
    assert!(frame.encrypted);
    assert_eq!(frame.cipher.as_deref(), Some("aes-256-gcm"));
    assert!(frame.payload_json.is_empty());
    assert_eq!(frame.padded_size, 1024);
    assert!(frame.verify().is_ok());
    assert_eq!(frame.open_encrypted(&key).unwrap(), r#"{"body":"hello"}"#);
    assert!(frame.open_encrypted(&wrong_key).is_err());

    let next = frame.decrement_hop(&key).unwrap().unwrap();
    assert_eq!(next.hop_ttl, DEFAULT_GOSSIP_TTL - 1);
    assert!(next.verify().is_ok());
    assert_eq!(next.open_encrypted(&key).unwrap(), r#"{"body":"hello"}"#);

    let mut tampered = frame.clone();
    tampered.payload_json = r#"{"body":"tampered"}"#.to_string();
    assert!(tampered.verify().is_err());

    // Large payload bumps to 4096 bucket
    let large = GarlicFrame::seal_encrypted(
        &key,
        "elysium-irc://hub.123456789abcde",
        "chat",
        &"x".repeat(2000),
        2,
        now_ms(),
    );
    assert_eq!(large.padded_size, 4096);
    assert!(large.verify().is_ok());
    assert_eq!(large.open_encrypted(&key).unwrap().len(), 2000);
}

#[test]
fn rate_limiting_blocks_flood_senders() {
    let id = HostIdentity::generate("floodtest");
    let mut engine = IrcEngine::new(id, None).with_rate_limit(3, 60_000);
    engine.join_user("spammer", false).unwrap();

    for i in 0..3 {
        engine
            .send_message("#general", "spammer", &format!("msg {}", i), false)
            .unwrap();
    }
    let err = engine
        .send_message("#general", "spammer", "msg 4 flood", false)
        .unwrap_err();
    assert_eq!(err.code, "RATE_LIMITED");
}

#[test]
fn volatile_default_reactions_and_search_do_not_persist_across_restart() {
    let dir = temp_dir("persist-state");
    let id = HostIdentity::load_or_generate(&dir, "vault").unwrap();
    {
        let mut engine = IrcEngine::new(id.clone(), Some(&dir));
        let (msg, _) = engine
            .send_message("#general", "dave", "Hello dnis://portal.123456789abcde 🔥", false)
            .unwrap();
        let reacted = engine
            .toggle_reaction("#general", &msg.id, "erin", "🔥")
            .unwrap();
        assert_eq!(reacted.reactions.get("🔥").unwrap(), &vec!["erin".to_string()]);
    }

    // Volatile by default: a fresh instance does not reload unsaved history.
    assert!(!dir.join("irc_state.json").exists());
    assert!(!dir.join("chat-snapshot.json").exists());
    let engine2 = IrcEngine::new(id, Some(&dir));
    assert!(!engine2.auto_recovery_enabled());
    let matches = engine2.search_messages("portal", Some("#general"));
    assert_eq!(matches.len(), 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rpc_handler_rejects_admin_delegation_and_serves_identity() {
    let id = HostIdentity::generate("rpcnode");
    let mut engine = IrcEngine::new(id, None);

    let resp = handle_rpc_request(
        &mut engine,
        RpcRequest {
            id: json!(1),
            method: "get_identity".to_string(),
            params: json!({}),
        },
    );
    assert!(resp.ok);

    let bad = handle_rpc_request(
        &mut engine,
        RpcRequest {
            id: json!(2),
            method: "addadmin".to_string(),
            params: json!({ "target": "mallory" }),
        },
    );
    assert!(!bad.ok);
    assert_eq!(bad.error.unwrap().code, "SUBORDINATE_ADMIN_FORBIDDEN");
}

fn snapshot_file(dir: &std::path::Path) -> PathBuf {
    dir.join("chat-snapshot.json")
}

#[test]
fn volatile_default_does_not_reload_without_snapshot() {
    let dir = temp_dir("volatile");
    let id = HostIdentity::load_or_generate(&dir, "vol").unwrap();
    {
        let mut engine = IrcEngine::new(id.clone(), Some(&dir));
        assert!(!engine.auto_recovery_enabled());
        assert_eq!(engine.recovery_status().mode, "volatile");
        engine.send_message("#general", "alice", "volatile hello", false).unwrap();
    }
    assert!(!snapshot_file(&dir).exists(), "no snapshot may be written while Auto-Recovery is OFF");
    let engine2 = IrcEngine::new(id.clone(), Some(&dir));
    assert!(engine2.search_messages("volatile", None).is_empty());
    assert!(!engine2.recovery_status().restored_from_snapshot);

    // Manual save works while OFF, but is NOT reloaded on restart while OFF.
    {
        let mut engine = IrcEngine::new(id.clone(), Some(&dir));
        engine.send_message("#general", "bob", "manual save me", false).unwrap();
        let st = engine.save_snapshot_manual().unwrap();
        assert!(st.snapshot_exists);
        assert_eq!(st.snapshot_trigger.as_deref(), Some("manual"));
    }
    let engine3 = IrcEngine::new(id, Some(&dir));
    assert!(engine3.search_messages("manual", None).is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn auto_recovery_on_writes_root_signed_snapshot_and_reloads_across_restart() {
    let dir = temp_dir("autorecover");
    let id = HostIdentity::load_or_generate(&dir, "recover").unwrap();
    {
        let mut engine = IrcEngine::new(id.clone(), Some(&dir));
        let st = engine.set_auto_recovery(true).unwrap();
        assert!(st.auto_recovery);
        let (msg, _) = engine
            .send_message("#general", "carol", "persist https://example.org/chat 🚀", false)
            .unwrap();
        engine.toggle_reaction("#general", &msg.id, "dave", "👍").unwrap();
        engine.send_message("#announcements", "host_recover", "host note", true).unwrap();
    }
    let raw = fs::read_to_string(snapshot_file(&dir)).unwrap();
    let snap: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(snap["format"], "elysiumx2-dnis-irc-chat-snapshot");
    assert_eq!(snap["signer_pubkey_hex"], id.certificate.public_key_hex);
    assert_eq!(snap["signature_hex"].as_str().unwrap().len(), 128);
    assert_eq!(snap["host_address"], id.certificate.address);
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty());

    // Fresh core instance restart reloads verified snapshot + keeps Auto-Recovery ON.
    let mut engine2 = IrcEngine::new(id.clone(), Some(&dir));
    assert!(engine2.auto_recovery_enabled());
    let st = engine2.recovery_status();
    assert!(st.restored_from_snapshot);
    assert!(st.startup_recovery_error.is_none());
    let hits = engine2.search_messages("persist", Some("#general"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].sender, "carol");
    assert_eq!(hits[0].reactions.get("👍").unwrap(), &vec!["dave".to_string()]);
    assert_eq!(engine2.search_messages("host note", Some("#announcements")).len(), 1);

    // Turning OFF stops automatic snapshots; clearing wipes the file.
    engine2.set_auto_recovery(false).unwrap();
    let before = fs::read_to_string(snapshot_file(&dir)).unwrap();
    engine2.send_message("#general", "erin", "after off", false).unwrap();
    assert_eq!(fs::read_to_string(snapshot_file(&dir)).unwrap(), before);
    let (cleared, st) = engine2.clear_disk_snapshot().unwrap();
    assert!(cleared);
    assert!(!st.snapshot_exists);
    let engine3 = IrcEngine::new(id, Some(&dir));
    assert!(!engine3.auto_recovery_enabled());
    assert!(engine3.search_messages("persist", None).is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tampered_snapshot_signature_is_rejected_fail_closed() {
    let dir = temp_dir("tamper");
    let id = HostIdentity::load_or_generate(&dir, "tamper").unwrap();
    {
        let mut engine = IrcEngine::new(id.clone(), Some(&dir));
        engine.set_auto_recovery(true).unwrap();
        engine.send_message("#general", "frank", "genuine message", false).unwrap();
    }
    // Tamper with message content while keeping the original signature.
    let raw = fs::read_to_string(snapshot_file(&dir)).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let msgs = v["state"]["channels"]["#general"]["messages"].as_array_mut().unwrap();
    msgs[0]["body"] = json!("forged injected message");
    fs::write(snapshot_file(&dir), serde_json::to_string_pretty(&v).unwrap()).unwrap();

    let engine2 = IrcEngine::new(id.clone(), Some(&dir));
    let st = engine2.recovery_status();
    assert!(!st.restored_from_snapshot);
    assert!(st.startup_recovery_error.is_some(), "tampered snapshot must be reported");
    assert!(engine2.search_messages("forged", None).is_empty());
    assert!(engine2.search_messages("genuine", None).is_empty());

    // Tampering with the signature itself is also rejected.
    let mut v2: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let sig = v2["signature_hex"].as_str().unwrap().to_string();
    let flipped = if sig.starts_with('0') { format!("1{}", &sig[1..]) } else { format!("0{}", &sig[1..]) };
    v2["signature_hex"] = json!(flipped);
    fs::write(snapshot_file(&dir), serde_json::to_string_pretty(&v2).unwrap()).unwrap();
    let engine3 = IrcEngine::new(id.clone(), Some(&dir));
    assert!(!engine3.recovery_status().restored_from_snapshot);
    assert!(engine3.search_messages("genuine", None).is_empty());

    // Verification against a different root key is rejected.
    let other = HostIdentity::generate("tamper");
    fs::write(snapshot_file(&dir), &raw).unwrap();
    let foreign = dnis_irc_core::snapshot::read_and_verify_snapshot(
        &snapshot_file(&dir),
        &other.public_key_bytes(),
        &other.certificate.address,
    );
    assert!(foreign.is_err());
    let ok = dnis_irc_core::snapshot::read_and_verify_snapshot(
        &snapshot_file(&dir),
        &id.public_key_bytes(),
        &id.certificate.address,
    );
    assert!(ok.is_ok());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn export_chat_json_txt_md_include_speakers_links_and_reactions() {
    let mut engine = IrcEngine::new(HostIdentity::generate("export"), None);
    let (msg, _) = engine
        .send_message("#general", "gina", "see https://example.org/a and dnis://site.abc123 :fire:", false)
        .unwrap();
    engine.toggle_reaction("#general", &msg.id, "hank", "🔥").unwrap();
    let j = engine.export_chat("json").unwrap();
    let v: serde_json::Value = serde_json::from_str(&j.content).unwrap();
    assert_eq!(v["message_count"], 1);
    assert!(v["speakers"].as_array().unwrap().iter().any(|s| s == "gina"));
    let ch = v["channels"].as_array().unwrap().iter().find(|c| c["name"] == "#general").unwrap();
    assert_eq!(ch["messages"][0]["hyperlinks"].as_array().unwrap().len(), 2);
    let t = engine.export_chat("txt").unwrap();
    assert!(t.content.contains("<gina>") && t.content.contains("🔥 (hank)"));
    let m = engine.export_chat("md").unwrap();
    assert!(m.content.contains("**gina**"));
    assert!(engine.export_chat("exe").is_err());
}
