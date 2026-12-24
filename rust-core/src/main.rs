use dnis_irc_core::engine::IrcEngine;
use dnis_irc_core::identity::{sanitize_label, HostIdentity};
use dnis_irc_core::rpc::serve_stdio_rpc;
use std::env;
use std::path::PathBuf;

fn env_nonempty(name: &str) -> Option<String> {
    env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn parse_bool(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes")
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut state_dir: Option<PathBuf> = None;
    let mut keys_dir_arg: Option<PathBuf> = None;
    let mut label_arg: Option<String> = None;
    let mut serve_rpc = false;
    let mut info_only = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                if let Some(val) = args.get(i + 1) {
                    state_dir = Some(PathBuf::from(val));
                    i += 1;
                }
            }
            "--keys-dir" => {
                if let Some(val) = args.get(i + 1) {
                    keys_dir_arg = Some(PathBuf::from(val));
                    i += 1;
                }
            }
            "--label" => {
                if let Some(val) = args.get(i + 1) {
                    label_arg = Some(val.clone());
                    i += 1;
                }
            }
            "--serve-rpc" => serve_rpc = true,
            "--info" => info_only = true,
            _ => {}
        }
        i += 1;
    }

    if state_dir.is_none() {
        state_dir = env_nonempty("DNIS_IRC_STATE_DIR").map(PathBuf::from);
    }

    // Container root: parent of the data dir (container layout: <root>/data, <root>/keys, <root>/container.json).
    let container_root: Option<PathBuf> = state_dir.as_ref().and_then(|d| {
        let abs = if d.is_absolute() { d.clone() } else { env::current_dir().map(|c| c.join(d)).unwrap_or(d.clone()) };
        abs.parent().map(|p| p.to_path_buf())
    });

    // container.json defaults (container root).
    let mut manifest: Option<serde_json::Value> = None;
    if let Some(root) = &container_root {
        let mp = root.join("container.json");
        if mp.exists() {
            match std::fs::read_to_string(&mp).ok().and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()) {
                Some(v) => manifest = Some(v),
                None => eprintln!("Warning: {} is not valid JSON; ignoring container manifest", mp.display()),
            }
        }
    }
    let manifest_str = |k: &str| manifest.as_ref().and_then(|m| m.get(k)).and_then(|v| v.as_str()).map(|s| s.to_string());

    // Label precedence: --label > DNIS_IRC_LABEL > container.json label > default.
    let label = label_arg
        .or_else(|| env_nonempty("DNIS_IRC_LABEL"))
        .or_else(|| manifest_str("label"))
        .unwrap_or_else(|| "elysium-hub".to_string());

    // Keys dir: --keys-dir > DNIS_IRC_KEYS_DIR > <container>/keys when the container layout exists.
    let keys_dir: Option<PathBuf> = keys_dir_arg
        .or_else(|| env_nonempty("DNIS_IRC_KEYS_DIR").map(PathBuf::from))
        .or_else(|| {
            let root = container_root.as_ref()?;
            let candidate = root.join("keys");
            let state_is_data = state_dir
                .as_ref()
                .and_then(|d| d.file_name())
                .map(|n| n == "data")
                .unwrap_or(false);
            if candidate.is_dir() || root.join("container.json").exists() || state_is_data {
                Some(candidate)
            } else {
                None
            }
        });

    let identity = match &state_dir {
        Some(dir) => match HostIdentity::load_with_keys_dir(dir, keys_dir.as_deref(), &label) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("FATAL: root identity error: {}", e);
                std::process::exit(2);
            }
        },
        None => HostIdentity::generate(&label),
    };

    // container.json hostAddress must equal the canonical elysium-irc://<label>.<id> (fail closed on mismatch).
    if let Some(declared) = manifest_str("hostAddress") {
        let declared = declared.trim().to_string();
        if declared.starts_with("elysium-irc://") && !declared.contains('<') && declared != identity.certificate.address {
            eprintln!(
                "FATAL: container.json hostAddress {} does not match the canonical root-key address {} - refusing to start",
                declared, identity.certificate.address
            );
            std::process::exit(2);
        }
        if declared != identity.certificate.address {
            // Placeholder ("<assigned-on-first-start>") or empty: record the canonical address.
            if let Some(root) = &container_root {
                if let Some(serde_json::Value::Object(mut obj)) = manifest.clone() {
                    obj.insert("hostAddress".to_string(), serde_json::Value::String(identity.certificate.address.clone()));
                    obj.insert("label".to_string(), serde_json::Value::String(sanitize_label(&identity.certificate.label)));
                    if let Ok(s) = serde_json::to_string_pretty(&serde_json::Value::Object(obj)) {
                        let _ = std::fs::write(root.join("container.json"), s + "\n");
                    }
                }
            }
        }
    }

    let mut engine = IrcEngine::new(identity, state_dir.as_deref());
    engine.set_container_info(
        keys_dir.as_ref().map(|k| k.display().to_string()),
        manifest_str("label").or_else(|| Some(label.clone())),
        manifest
            .as_ref()
            .and_then(|m| m.get("port"))
            .and_then(|v| v.as_u64())
            .or_else(|| env_nonempty("PORT").and_then(|p| p.parse::<u64>().ok())),
    );

    // Auto-Recovery default: DNIS_IRC_AUTO_RECOVERY (env/CLI) overrides container.json autoRecovery,
    // and only applies when the host admin has never stored a signed recovery preference yet.
    let want_auto = match env_nonempty("DNIS_IRC_AUTO_RECOVERY") {
        Some(v) => parse_bool(&v),
        None => manifest
            .as_ref()
            .and_then(|m| m.get("autoRecovery"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    };
    if want_auto {
        if let Some(dir) = &state_dir {
            if !dir.join("chat-recovery.json").exists() {
                if let Err(e) = engine.set_auto_recovery(true) {
                    eprintln!("Could not enable Auto-Recovery from container defaults: {}", e.message);
                }
            }
        }
    }
    let recovery = engine.recovery_status();
    if let Some(err) = &recovery.startup_recovery_error {
        eprintln!("Chat recovery warning: {}", err);
    }
    if recovery.saved_snapshot_available {
        eprintln!(
            "Saved signed chat snapshot available ({} messages) - Auto-Recovery is OFF; the host admin can restore it via Restore Saved Snapshot.",
            recovery.saved_snapshot_message_count
        );
    }

    if info_only || !serve_rpc {
        let info = serde_json::json!({
            "certificate": engine.certificate(),
            "host_nick": engine.host_nick(),
            "channels": engine.list_channels(),
            "keys_dir": keys_dir.as_ref().map(|k| k.display().to_string()),
            "sole_admin_invariant": "SOLE_ROOT_CERT_HOST_ONLY:NO_SUBORDINATE_ADMINS"
        });
        println!("{}", serde_json::to_string_pretty(&info).unwrap());
        if !serve_rpc {
            return;
        }
    }

    if let Err(e) = serve_stdio_rpc(&mut engine) {
        eprintln!("RPC server error: {}", e);
        std::process::exit(1);
    }
}
