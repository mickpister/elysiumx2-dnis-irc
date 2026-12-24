use dnis_irc_core::engine::IrcEngine;
use dnis_irc_core::files::{encode_base64, sanitize_filename, sanitize_mime, sha256_hex, MAX_FILE_BYTES};
use dnis_irc_core::identity::{derive_base58_id, HostIdentity};
use dnis_irc_core::rpc::{handle_rpc_request, RpcRequest};
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("dnis-irc-files-{}-{}-{}", name, std::process::id(), rand::random::<u32>()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn engine(dir: &PathBuf, label: &str) -> IrcEngine {
    let id = HostIdentity::load_or_generate(dir, label).expect("identity");
    IrcEngine::new(id, Some(dir.as_path()))
}

fn rpc(e: &mut IrcEngine, method: &str, params: serde_json::Value) -> serde_json::Value {
    let req: RpcRequest = serde_json::from_value(serde_json::json!({"id": 1, "method": method, "params": params})).unwrap();
    serde_json::to_value(handle_rpc_request(e, req)).unwrap()
}

#[test]
fn filename_and_mime_sanitization() {
    assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
    assert_eq!(sanitize_filename("C:\\Users\\x\\evil\r\n.txt"), "evil.txt");
    assert_eq!(sanitize_filename("..."), "shared-file");
    assert_eq!(sanitize_filename("a<b>:c.txt"), "a_b__c.txt");
    assert_eq!(sanitize_mime("Text/HTML; charset=utf-8"), "text/html");
    assert_eq!(sanitize_mime("bogus"), "application/octet-stream");
    assert_eq!(sanitize_mime("a/b\r\nX: y"), "application/octet-stream");
}

#[test]
fn base58_leading_zero_bytes_are_preserved() {
    assert_eq!(bs58::encode([0u8]).into_string(), "1");
    assert_eq!(bs58::encode([0u8, 0u8]).into_string(), "11");
    // Address derivation stays consistent: leading zero digest byte -> leading '1'.
    let mut seen_zero = false;
    for i in 0..20000u32 {
        let mut pk = [0u8; 32];
        pk[..4].copy_from_slice(&i.to_le_bytes());
        let id = derive_base58_id(&pk, "b58");
        if id.starts_with('1') {
            seen_zero = true;
        }
    }
    assert!(seen_zero, "some derived ids start with leading-zero '1'");
}

#[test]
fn shared_files_limit_volatile_loss_and_snapshot_restore() {
    let dir = tmp("core");
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let file_id;
    {
        let mut e = engine(&dir, "files");
        e.join_user("alice", false).unwrap();
        let (meta, msg, _) = e
            .share_file("#general", "alice", "../notes.bin", "application/pdf", &encode_base64(&data), false)
            .unwrap();
        assert_eq!(meta.filename, "notes.bin");
        assert_eq!(meta.size, data.len());
        assert_eq!(meta.sha256, sha256_hex(&data));
        assert!(msg.file.is_some());
        file_id = meta.id.clone();

        let too_big = vec![7u8; MAX_FILE_BYTES + 1];
        let err = e.share_file("#general", "alice", "big.bin", "", &encode_base64(&too_big), false).unwrap_err();
        assert_eq!(err.code, "FILE_TOO_LARGE");

        let listed = e.list_shared_files(None);
        assert_eq!(listed["file_count"], 1);
        let (_, b64) = e.get_shared_file(&file_id).unwrap();
        assert_eq!(b64, encode_base64(&data));

        // Volatile: no snapshot written when Auto-Recovery is OFF and no manual save.
        assert!(!dir.join("chat-snapshot.json").exists());
    }
    {
        // Fresh start without save: file is gone.
        let e = engine(&dir, "files");
        assert_eq!(e.list_shared_files(None)["file_count"], 0);
    }

    // Save snapshot with file, restart, restore.
    {
        let mut e = engine(&dir, "files");
        e.join_user("alice", false).unwrap();
        let (meta, _, _) = e.share_file("#general", "alice", "notes.bin", "application/pdf", &encode_base64(&data), false).unwrap();
        assert_ne!(meta.id, "");
        e.save_snapshot_manual().unwrap();
        let r = rpc(&mut e, "list_files", serde_json::json!({}));
        assert_eq!(r["result"]["file_count"], 1);
    }
    {
        let mut e = engine(&dir, "files");
        assert_eq!(e.list_shared_files(None)["file_count"], 0, "Auto-Recovery OFF: not auto-loaded");
        e.restore_saved_snapshot().unwrap();
        let listed = e.list_shared_files(None);
        assert_eq!(listed["file_count"], 1);
        let id = listed["files"][0]["id"].as_str().unwrap().to_string();
        let (meta, b64) = e.get_shared_file(&id).unwrap();
        assert_eq!(meta.sha256, sha256_hex(&data));
        assert_eq!(b64, encode_base64(&data));
    }

    // Tampered file bytes inside snapshot -> fail closed.
    let snap_path = dir.join("chat-snapshot.json");
    let mut snap: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&snap_path).unwrap()).unwrap();
    snap["state"]["files"][0]["data_base64"] = serde_json::json!(encode_base64(b"tampered"));
    std::fs::write(&snap_path, serde_json::to_string(&snap).unwrap()).unwrap();
    {
        let mut e = engine(&dir, "files");
        assert!(e.restore_saved_snapshot().is_err());
        assert_eq!(e.list_shared_files(None)["file_count"], 0);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn session_total_cap_is_enforced() {
    let dir = tmp("cap");
    let mut e = engine(&dir, "cap");
    e.join_user("alice", false).unwrap();
    let chunk = encode_base64(&vec![1u8; MAX_FILE_BYTES]);
    for _ in 0..10 {
        e.share_file("#general", "alice", "c.bin", "", &chunk, false).unwrap();
    }
    let err = e.share_file("#general", "alice", "c.bin", "", &encode_base64(&[1u8]), false).unwrap_err();
    assert_eq!(err.code, "SESSION_STORAGE_FULL");
    let _ = std::fs::remove_dir_all(&dir);
}
