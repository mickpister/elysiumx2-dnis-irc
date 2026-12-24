use dnis_irc_core::engine::IrcEngine;
use dnis_irc_core::identity::HostIdentity;
use dnis_irc_core::rpc::serve_stdio_rpc;
use std::env;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut state_dir: Option<PathBuf> = None;
    let mut label = "elysium-hub".to_string();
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
            "--label" => {
                if let Some(val) = args.get(i + 1) {
                    label = val.clone();
                    i += 1;
                }
            }
            "--serve-rpc" => serve_rpc = true,
            "--info" => info_only = true,
            _ => {}
        }
        i += 1;
    }

    let identity = match &state_dir {
        Some(dir) => HostIdentity::load_or_generate(dir, &label).expect("failed to load or generate root identity"),
        None => HostIdentity::generate(&label),
    };

    let mut engine = IrcEngine::new(identity, state_dir.as_deref());

    // Wizard default: DNIS_IRC_AUTO_RECOVERY=1 turns Auto-Recovery ON only when the
    // host admin has never stored a signed recovery preference yet.
    let want_auto = std::env::var("DNIS_IRC_AUTO_RECOVERY")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"))
        .unwrap_or(false);
    if want_auto {
        if let Some(dir) = &state_dir {
            if !dir.join("chat-recovery.json").exists() {
                if let Err(e) = engine.set_auto_recovery(true) {
                    eprintln!("Could not enable Auto-Recovery from DNIS_IRC_AUTO_RECOVERY: {}", e.message);
                }
            }
        }
    }
    let recovery = engine.recovery_status();
    if let Some(err) = &recovery.startup_recovery_error {
        eprintln!("Chat recovery warning: {}", err);
    }

    if info_only || !serve_rpc {
        let info = serde_json::json!({
            "certificate": engine.certificate(),
            "host_nick": engine.host_nick(),
            "channels": engine.list_channels(),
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
