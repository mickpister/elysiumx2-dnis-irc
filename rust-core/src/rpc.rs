use crate::engine::{is_forbidden_admin_action, EngineError, IrcEngine, ModerationRequest};
use crate::garlic::{GarlicFrame, DEFAULT_GOSSIP_TTL};
use crate::identity::now_ms;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

#[derive(Debug, Deserialize)]
pub struct RpcRequest {
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct RpcResponse {
    pub id: Value,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<EngineError>,
}

impl RpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, error: EngineError) -> Self {
        Self {
            id,
            ok: false,
            result: None,
            error: Some(error),
        }
    }
}

pub fn handle_rpc_request(engine: &mut IrcEngine, req: RpcRequest) -> RpcResponse {
    let id = req.id;
    let method = req.method.trim();

    if is_forbidden_admin_action(method) {
        return RpcResponse::err(id, EngineError::subordinate_admin_forbidden(method));
    }

    match method {
        "get_identity" => RpcResponse::ok(
            id,
            json!({
                "certificate": engine.certificate(),
                "host_nick": engine.host_nick(),
                "sole_admin_policy": "Only the root-certificate host of this elysium-irc:// address has administrative authority. Subordinate admins are permanently forbidden."
            }),
        ),
        "issue_host_challenge" => {
            let (nonce, expires_at_ms, ttl_ms) = engine.issue_host_challenge();
            RpcResponse::ok(
                id,
                json!({
                    "challenge": nonce,
                    "nonce": nonce,
                    "expires_at_ms": expires_at_ms,
                    "ttl_ms": ttl_ms,
                    "algorithm": "Ed25519",
                    "signing_payload_prefix": "ELYSIUM-IRC-HOST-CHALLENGE|v1|",
                    "single_use": true
                }),
            )
        }
        "sign_host_challenge" => {
            // Locked-down local signing helper: only signs a challenge this core
            // issued that is still pending and unexpired. Arbitrary payloads are refused.
            let challenge = req.params.get("challenge").and_then(|v| v.as_str()).unwrap_or("");
            if challenge.is_empty() {
                return RpcResponse::err(id, EngineError::new("INVALID_PARAMS", "challenge required"));
            }
            match engine.sign_issued_host_challenge(challenge) {
                Ok(signature_hex) => RpcResponse::ok(id, json!({ "signature_hex": signature_hex })),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "verify_host_challenge" => {
            let challenge = req.params.get("challenge").and_then(|v| v.as_str()).unwrap_or("");
            let sig = req.params.get("signature_hex").and_then(|v| v.as_str()).unwrap_or("");
            match engine.verify_issued_host_challenge(challenge, sig) {
                Ok(()) => RpcResponse::ok(id, json!({ "verified": true })),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "get_dnis_service" => {
            let mut d = engine.dnis_service_descriptor();
            if let Some(port) = req.params.get("port").and_then(|v| v.as_u64()) {
                d["port"] = json!(port);
            }
            RpcResponse::ok(id, d)
        }
        "list_moderation_lists" => {
            let (banned, muted) = engine.moderation_lists();
            RpcResponse::ok(id, json!({ "banned_nicks": banned, "muted_nicks": muted }))
        }
        "restore_snapshot" => match engine.restore_saved_snapshot() {
            Ok(st) => RpcResponse::ok(id, json!(st)),
            Err(e) => RpcResponse::err(id, e),
        },
        "list_channels" => RpcResponse::ok(
            id,
            json!({
                "channels": engine.list_channels(),
                "users": engine.list_users(),
            }),
        ),
        "get_channel_state" => {
            let channel = req.params.get("channel").and_then(|v| v.as_str()).unwrap_or("#general");
            match engine.get_channel(channel) {
                Ok(ch) => RpcResponse::ok(
                    id,
                    json!({
                        "channel": ch,
                        "users": engine.list_users(),
                    }),
                ),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "join_user" => {
            let nick = req.params.get("nick").and_then(|v| v.as_str()).unwrap_or("");
            let as_host = req.params.get("as_verified_host").and_then(|v| v.as_bool()).unwrap_or(false);
            match engine.join_user(nick, as_host) {
                Ok(u) => RpcResponse::ok(id, json!({ "user": u, "users": engine.list_users() })),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "part_user" => {
            let nick = req.params.get("nick").and_then(|v| v.as_str()).unwrap_or("");
            match engine.part_user(nick) {
                Ok(()) => RpcResponse::ok(id, json!({ "users": engine.list_users() })),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "send_message" => {
            let channel = req.params.get("channel").and_then(|v| v.as_str()).unwrap_or("#general");
            let sender = req.params.get("sender").and_then(|v| v.as_str()).unwrap_or("");
            let body = req.params.get("body").and_then(|v| v.as_str()).unwrap_or("");
            let as_host = req.params.get("as_verified_host").and_then(|v| v.as_bool()).unwrap_or(false);
            match engine.send_message(channel, sender, body, as_host) {
                Ok((msg, frame)) => RpcResponse::ok(id, json!({ "message": msg, "garlic_frame": frame })),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "toggle_reaction" => {
            let channel = req.params.get("channel").and_then(|v| v.as_str()).unwrap_or("#general");
            let message_id = req.params.get("message_id").and_then(|v| v.as_str()).unwrap_or("");
            let nick = req.params.get("nick").and_then(|v| v.as_str()).unwrap_or("");
            let emoji = req.params.get("emoji").and_then(|v| v.as_str()).unwrap_or("");
            match engine.toggle_reaction(channel, message_id, nick, emoji) {
                Ok(msg) => RpcResponse::ok(id, json!({ "message": msg })),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "search_messages" => {
            let query = req.params.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let channel = req.params.get("channel").and_then(|v| v.as_str());
            let matches = engine.search_messages(query, channel);
            RpcResponse::ok(id, json!({ "messages": matches }))
        }
        "moderate" => match serde_json::from_value::<ModerationRequest>(req.params) {
            Ok(mod_req) => match engine.apply_moderation(mod_req) {
                Ok(res) => RpcResponse::ok(id, json!(res)),
                Err(e) => RpcResponse::err(id, e),
            },
            Err(e) => RpcResponse::err(
                id,
                EngineError::new("INVALID_PARAMS", format!("Invalid moderation request: {}", e)),
            ),
        },
        "sign_and_moderate_as_host" => {
            let action = req.params.get("action").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let nonce = req
                .params
                .get("nonce")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("host-{}-{}", now_ms(), rand::random::<u64>()));
            let unsigned = ModerationRequest {
                action,
                channel: req.params.get("channel").and_then(|v| v.as_str()).map(|s| s.to_string()),
                target: req.params.get("target").and_then(|v| v.as_str()).map(|s| s.to_string()),
                message_id: req.params.get("message_id").and_then(|v| v.as_str()).map(|s| s.to_string()),
                topic: req.params.get("topic").and_then(|v| v.as_str()).map(|s| s.to_string()),
                reason: req.params.get("reason").and_then(|v| v.as_str()).map(|s| s.to_string()),
                nonce,
                timestamp_ms: now_ms(),
                signer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            };
            let signed = engine.sign_moderation_as_host(unsigned);
            match engine.apply_moderation(signed) {
                Ok(res) => RpcResponse::ok(id, json!(res)),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "share_file" => {
            let p = |k: &str| req.params.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let channel = {
                let c = p("channel");
                if c.is_empty() { "#general".to_string() } else { c }
            };
            let sender = p("sender");
            let filename = p("filename");
            let mime = p("mime_type");
            let data = p("data_base64");
            let as_host = req.params.get("as_verified_host").and_then(|v| v.as_bool()).unwrap_or(false);
            match engine.share_file(&channel, &sender, &filename, &mime, &data, as_host) {
                Ok((file, message, frame)) => RpcResponse::ok(id, json!({ "file": file, "message": message, "garlic_frame": frame })),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "list_files" => {
            let channel = req.params.get("channel").and_then(|v| v.as_str());
            RpcResponse::ok(id, engine.list_shared_files(channel))
        }
        "get_file" => {
            let fid = req.params.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match engine.get_shared_file(fid) {
                Ok((meta, data_base64)) => RpcResponse::ok(id, json!({
                    "file": meta,
                    "data_base64": data_base64,
                    "content_disposition": crate::files::content_disposition_attachment(&meta.filename),
                })),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "get_recovery_status" => RpcResponse::ok(id, json!(engine.recovery_status())),
        "set_auto_recovery" => {
            let Some(enabled) = req.params.get("enabled").and_then(|v| v.as_bool()) else {
                return RpcResponse::err(id, EngineError::new("INVALID_PARAMS", "enabled (boolean) required"));
            };
            match engine.set_auto_recovery(enabled) {
                Ok(st) => RpcResponse::ok(id, json!(st)),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "save_snapshot" => match engine.save_snapshot_manual() {
            Ok(st) => RpcResponse::ok(id, json!(st)),
            Err(e) => RpcResponse::err(id, e),
        },
        "clear_snapshot" => match engine.clear_disk_snapshot() {
            Ok((existed, st)) => RpcResponse::ok(id, json!({ "cleared": existed, "status": st })),
            Err(e) => RpcResponse::err(id, e),
        },
        "export_chat" => {
            let format = req.params.get("format").and_then(|v| v.as_str()).unwrap_or("json");
            match engine.export_chat(format) {
                Ok(ex) => RpcResponse::ok(id, json!(ex)),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "attempt_admin_delegation" => {
            let attempted = req
                .params
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("addadmin");
            RpcResponse::err(id, EngineError::subordinate_admin_forbidden(attempted))
        }
        "seal_garlic_frame" => {
            let payload_type = req.params.get("payload_type").and_then(|v| v.as_str()).unwrap_or("gossip_sync");
            let payload_json = req.params.get("payload_json").and_then(|v| v.as_str()).unwrap_or("{}");
            let hop_ttl = req
                .params
                .get("hop_ttl")
                .and_then(|v| v.as_u64())
                .map(|n| n as u8)
                .unwrap_or(DEFAULT_GOSSIP_TTL);
            let frame = GarlicFrame::seal_encrypted(
                engine.session_garlic_key(),
                &engine.certificate().address,
                payload_type,
                payload_json,
                hop_ttl,
                now_ms(),
            );
            RpcResponse::ok(id, json!({ "garlic_frame": frame }))
        }
        "verify_garlic_frame" => match serde_json::from_value::<GarlicFrame>(req.params) {
            Ok(frame) => match frame.verify() {
                Ok(()) => RpcResponse::ok(id, json!({ "verified": true, "frame_id": frame.frame_id })),
                Err(e) => RpcResponse::err(id, EngineError::new("INVALID_GARLIC_FRAME", e)),
            },
            Err(e) => RpcResponse::err(
                id,
                EngineError::new("INVALID_PARAMS", format!("Invalid garlic frame: {}", e)),
            ),
        },
        other => RpcResponse::err(
            id,
            EngineError::new("UNKNOWN_METHOD", format!("Unknown RPC method '{}'", other)),
        ),
    }
}

pub fn serve_stdio_rpc(engine: &mut IrcEngine) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<RpcRequest>(trimmed) {
            Ok(req) => handle_rpc_request(engine, req),
            Err(e) => RpcResponse::err(
                Value::Null,
                EngineError::new("PARSE_ERROR", format!("Invalid JSON-RPC line: {}", e)),
            ),
        };
        let encoded = serde_json::to_string(&response).unwrap_or_else(|_| {
            r#"{"id":null,"ok":false,"error":{"code":"ENCODE_ERROR","message":"Failed to serialize response"}}"#.to_string()
        });
        writeln!(out, "{}", encoded)?;
        out.flush()?;
    }
    Ok(())
}
