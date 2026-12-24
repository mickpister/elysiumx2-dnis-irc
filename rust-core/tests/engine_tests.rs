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
    let frame = GarlicFrame::seal(
        "elysium-irc://hub.123456789abcde",
        "chat",
        r#"{"body":"hello"}"#.to_string(),
        DEFAULT_GOSSIP_TTL,
        now_ms(),
    );
    assert_eq!(frame.padded_size, 1024);
    assert!(frame.verify().is_ok());

    let next = frame.decrement_hop().unwrap();
    assert_eq!(next.hop_ttl, DEFAULT_GOSSIP_TTL - 1);
    assert!(next.verify().is_ok());

    let mut tampered = frame.clone();
    tampered.payload_json = r#"{"body":"tampered"}"#.to_string();
    assert!(tampered.verify().is_err());

    // Large payload bumps to 4096 bucket
    let large = GarlicFrame::seal(
        "elysium-irc://hub.123456789abcde",
        "chat",
        "x".repeat(2000),
        2,
        now_ms(),
    );
    assert_eq!(large.padded_size, 4096);
    assert!(large.verify().is_ok());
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
fn channel_and_message_persistence_and_reactions_and_search() {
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

    // Reload from disk
    let engine2 = IrcEngine::new(id, Some(&dir));
    let matches = engine2.search_messages("portal", Some("#general"));
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].reactions.get("🔥").unwrap(), &vec!["erin".to_string()]);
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
