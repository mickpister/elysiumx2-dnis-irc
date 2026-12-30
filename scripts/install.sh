#!/bin/sh
# ==============================================================================
# ElysiumX² DNIS IRC Container — Full Installer & Auto-Start Script (install.sh)
# ==============================================================================
# Repository : https://github.com/mickpister/elysiumx2-dnis-irc
# Port       : 17780 (isolated BusyBox IRC container; registers with 127.0.0.1:17777)
# Health     : http://127.0.0.1:17780/health
# Isolation  : ~/.elysiumx2-dnis-irc-container/<label>/busybox-root/ (separate from DNIS web container)
# Storage    : Volatile RAM chat & 10 MB session-scoped files (Auto-Recovery OFF by default)
#
# HOW TO RUN (FALLBACK / MANUAL INSTRUCTIONS):
#   Android (Termux):
#     1. Open Termux, save or paste this script:
#          nano install.sh   (paste script, Ctrl+O, Enter, Ctrl+X)
#     2. Run:
#          sh install.sh --label elysium-hub
#
#   iOS (iSH Shell - Alpine):
#     1. Open iSH (bash is not required; this script installs all dependencies)
#     2. Paste script: vi install.sh
#     3. Run: sh install.sh --label elysium-hub
#
#   Linux & macOS:
#     sh install.sh --label elysium-hub
#
#   VPN / PROXY NOTE:
#     If a VPN, proxy or web forwarding is active, the daemon may not configure
#     or sync with your container (Termux, iSH or local). Pause it, or exclude
#     Termux and ElysiumX² from it (split tunneling), then press Confirm Daemon.
#
# FLAGS:
#   --label <name>            IRC hub label (default: elysium-hub)
#   --port <port>             Local IRC daemon port (default: 17780)
#   --router-url <url>        Local DNIS router URL (default: http://127.0.0.1:17777)
#   --keys-dir <path>         Optional dir with exported root-cert.pem / root-key.pem
#   --data-dir <path>         Isolated BusyBox root (default: ~/.elysiumx2-dnis-irc-container/<label>/busybox-root)
#   --auto-recovery <on|off>  Container snapshot Auto-Recovery (default: off)
#   --source <local-path>     Use a local repo checkout instead of git clone
#   --no-autostart            Write service unit files without enabling systemd/launchd
#   --no-deps                 Skip OS package manager installation
# ==============================================================================
set -eu
# pipefail became POSIX in 2024; keep it enabled wherever the shell supports it.
if (set -o pipefail) 2>/dev/null; then
  set -o pipefail
fi

REPO_URL="${DNIS_IRC_REPO_URL:-https://github.com/mickpister/elysiumx2-dnis-irc.git}"
LABEL="${DNIS_IRC_LABEL:-elysium-hub}"
PORT="${DNIS_IRC_PORT:-17780}"
ROUTER_URL="${DNIS_ROUTER_URL:-http://127.0.0.1:17777}"
KEYS_DIR="${DNIS_IRC_KEYS_DIR:-}"
DATA_DIR="${DNIS_IRC_DATA_DIR:-}"
AUTO_RECOVERY="${DNIS_IRC_AUTO_RECOVERY:-off}"
SOURCE_DIR="${DNIS_IRC_SOURCE_DIR:-}"
NO_AUTOSTART=0
NO_DEPS=0
CONTAINER_ROLE="${DNIS_CONTAINER_ROLE:-irc-forum}"
CONTAINER_VISIBILITY="${DNIS_CONTAINER_VISIBILITY:-public}"
REFORMAT=0
MIGRATE_PREFER="${DNIS_MIGRATE_PREFER:-}"

# Print a value as a single-quoted POSIX shell word. The trailing marker preserves newlines.
sh_quote() {
  printf "'"
  printf '%sx' "$1" | awk '
    BEGIN { Q = sprintf("%c", 39) }
    { buf = buf sep $0; sep = "\n" }
    END {
      line = substr(buf, 1, length(buf) - 1)
      while ((idx = index(line, Q)) > 0) {
        printf "%s", substr(line, 1, idx - 1)
        printf "%s\\%s%s", Q, Q, Q
        line = substr(line, idx + 1)
      }
      printf "%s", line
    }'
  printf "'"
}

# Termux services and boot scripts must use the Termux shell directly.
runner_shell() {
  if [ "$PLATFORM" = "termux" ] && [ -x /data/data/com.termux/files/usr/bin/sh ]; then
    printf '/data/data/com.termux/files/usr/bin/sh\n'
  else
    printf '/bin/sh\n'
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --label|--port|--router-url|--keys-dir|--data-dir|--auto-recovery|--source|--role|--visibility|--migrate-prefer)
      if [ "$#" -lt 2 ]; then
        echo "[irc-install] ERROR: $1 requires a value." >&2
        exit 1
      fi
      ;;
  esac
  case "$1" in
    --label) LABEL="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --router-url) ROUTER_URL="${2:-}"; shift 2 ;;
    --keys-dir) KEYS_DIR="${2:-}"; shift 2 ;;
    --data-dir) DATA_DIR="${2:-}"; shift 2 ;;
    --auto-recovery) AUTO_RECOVERY="${2:-}"; shift 2 ;;
    --source) SOURCE_DIR="${2:-}"; shift 2 ;;
    --role) CONTAINER_ROLE="$2"; shift 2 ;;
    --visibility) CONTAINER_VISIBILITY="$2"; shift 2 ;;
    --reformat) REFORMAT=1; shift ;;
    --migrate-prefer) MIGRATE_PREFER="$2"; shift 2 ;;
    --no-autostart) NO_AUTOSTART=1; shift ;;
    --no-deps) NO_DEPS=1; shift ;;
    -h|--help)
      sed -n '2,42p' "$0"
      exit 0
      ;;
    *)
      echo "[irc-install] Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

LABEL="$(printf '%s' "$LABEL" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9-]/-/g; s/^-*//; s/-*$//')"
[ -n "$LABEL" ] || LABEL="elysium-hub"

BASE_DIR="$HOME/.elysiumx2-dnis"
UNIFIED_ROOT="$BASE_DIR/$LABEL"
[ -n "$DATA_DIR" ] || DATA_DIR="$UNIFIED_ROOT/busybox-root"
LEGACY_IRC_ROOT="$HOME/.elysiumx2-dnis-irc-container/$LABEL/busybox-root"
# PLAN-v2 §1b: cryptographically verify signed tombstone against pinned role/identity issuer before removing leftovers (fail-closed)
if [ -f "$UNIFIED_ROOT/container-tombstone.json" ]; then
  if node --input-type=module -e '
    import fs from "node:fs"; import crypto from "node:crypto";
    const dataDir = process.argv[1];
    const t = JSON.parse(fs.readFileSync(dataDir + "/container-tombstone.json", "utf8"));
    if (!t || t.schema !== "elysiumx2-dnis-container-tombstone/1" || !t.signature || !t.issuerClassicalPublicKeyPem || !t.issuerPqcPublicKeyHex) process.exit(1);
    const lp16 = (x) => { const b = typeof x === "string" ? Buffer.from(x, "utf8") : Buffer.from(x); const l = Buffer.alloc(2); l.writeUInt16BE(b.length, 0); return Buffer.concat([l, b]); };
    const dh = (tag, ...parts) => crypto.createHash("sha3-256").update(Buffer.concat([lp16(tag), ...parts.map(lp16)])).digest();
    const pem = String(t.issuerClassicalPublicKeyPem).replace(/\r\n/g, "\n");
    const pqc = String(t.issuerPqcPublicKeyHex).toLowerCase();
    // Pin against container-role.json if present (prevents attacker-signed forged tombstone)
    if (fs.existsSync(dataDir + "/container-role.json")) {
      const r = JSON.parse(fs.readFileSync(dataDir + "/container-role.json", "utf8"));
      if (!r || !r.issuerClassicalPublicKeyPem || !r.issuerPqcPublicKeyHex) process.exit(1);
      const rPem = String(r.issuerClassicalPublicKeyPem).replace(/\r\n/g, "\n");
      const rPqc = String(r.issuerPqcPublicKeyHex).toLowerCase();
      if (rPem !== pem || rPqc !== pqc) process.exit(1);
      if (r.nodeAddress !== t.nodeAddress || r.recordDigestHex !== t.deletedRoleDigestHex || r.sequence !== t.deletedSequence) process.exit(1);
      if (String(r.genesisAnchor || "").toLowerCase() !== String(t.genesisAnchor || "").toLowerCase()) process.exit(1);
    }
    // Also pin against site-identity.json if present
    for (const idFile of [dataDir + "/site-identity.json", dataDir + "/keys/site-identity.json"]) {
      if (fs.existsSync(idFile)) {
        const id = JSON.parse(fs.readFileSync(idFile, "utf8"));
        const idPem = id?.signingKeys?.classicalPublicKeyPem ? String(id.signingKeys.classicalPublicKeyPem).replace(/\r\n/g, "\n") : null;
        const idPqc = id?.signingKeys?.pqcPublicKeyHex ? String(id.signingKeys.pqcPublicKeyHex).toLowerCase() : null;
        if (idPem && idPem !== pem) process.exit(1);
        if (idPqc && idPqc !== pqc) process.exit(1);
      }
    }
    const msg = dh("ElysiumX2/DNIS/ContainerTombstone/v1", t.schema, t.nodeAddress, t.role, t.mode, t.visibility, t.deletedRoleDigestHex, String(t.deletedSequence), t.genesisAnchor, String(t.deletedAt), t.challengeId, t.nonceHex, pem, pqc);
    const h1 = dh("ElysiumX2/HybridSig/v1", t.signature.suiteId, pqc, msg);
    const edOk = crypto.verify(null, h1, crypto.createPublicKey(pem), Buffer.from(t.signature.classicalSigBase64, "base64"));
    const h2 = dh("ElysiumX2/HybridSig/ML-DSA-65/v2", h1, Buffer.from(t.signature.classicalSigBase64, "base64"));
    const mlOk = crypto.verify(null, h2, crypto.createPublicKey({ key: Buffer.from(pqc, "hex"), format: "der", type: "spki" }), Buffer.from(t.signature.pqcSignatureHex, "hex"));
    const expDig = dh("ElysiumX2/DNIS/ContainerTombstoneDigest/v1", msg.toString("hex"), t.signature.classicalSigBase64, t.signature.pqcSignatureHex).toString("hex");
    if (!edOk || !mlOk || expDig !== t.tombstoneDigestHex) process.exit(1);
  ' "$UNIFIED_ROOT" 2>/dev/null; then
    echo "[irc-install] Verified signed deletion tombstone in $UNIFIED_ROOT; removing leftover files..."
    rm -rf "$UNIFIED_ROOT/busybox-root" "$UNIFIED_ROOT/keys" "$UNIFIED_ROOT/irc" "$UNIFIED_ROOT/container-role.json" "$UNIFIED_ROOT/container-role-chain.json" "$UNIFIED_ROOT/site-identity.json" "$UNIFIED_ROOT/container-tombstone.json"
  else
    echo "[irc-install] ERROR: container-tombstone.json failed pinned hybrid cryptographic verification — refusing to wipe container." >&2
    exit 1
  fi
fi
# CONTRACT-v2 §1.4: auto-detect and cryptographically verify already assigned container
if [ -f "$UNIFIED_ROOT/container-role.json" ] && [ "$REFORMAT" -ne 1 ]; then
  if ASSIGNED_INFO="$(node --input-type=module -e '
    import fs from "node:fs"; import crypto from "node:crypto";
    const dataDir = process.argv[1];
    const r = JSON.parse(fs.readFileSync(dataDir + "/container-role.json", "utf8"));
    if (!r || r.schema !== "elysiumx2-dnis-container-role/1" || !r.signature || !r.issuerClassicalPublicKeyPem || !r.issuerPqcPublicKeyHex) process.exit(1);
    const lp16 = (x) => { const b = typeof x === "string" ? Buffer.from(x, "utf8") : Buffer.from(x); const l = Buffer.alloc(2); l.writeUInt16BE(b.length, 0); return Buffer.concat([l, b]); };
    const dh = (tag, ...parts) => crypto.createHash("sha3-256").update(Buffer.concat([lp16(tag), ...parts.map(lp16)])).digest();
    const pem = String(r.issuerClassicalPublicKeyPem).replace(/\r\n/g, "\n");
    const pqc = String(r.issuerPqcPublicKeyHex).toLowerCase();
    for (const idFile of [dataDir + "/site-identity.json", dataDir + "/keys/site-identity.json"]) {
      if (fs.existsSync(idFile)) {
        const id = JSON.parse(fs.readFileSync(idFile, "utf8"));
        const idPem = id?.signingKeys?.classicalPublicKeyPem ? String(id.signingKeys.classicalPublicKeyPem).replace(/\r\n/g, "\n") : null;
        const idPqc = id?.signingKeys?.pqcPublicKeyHex ? String(id.signingKeys.pqcPublicKeyHex).toLowerCase() : null;
        if (idPem && idPem !== pem) process.exit(1);
        if (idPqc && idPqc !== pqc) process.exit(1);
        if (id?.distributedId && id.distributedId !== r.nodeAddress) process.exit(1);
      }
    }
    const msg = dh("ElysiumX2/DNIS/ContainerRole/v1", r.schema, r.role, r.mode, r.visibility, String(r.sequence), r.previousDigest, r.genesisAnchor, r.nodeAddress, r.ceremonyDigest, String(r.issuedAt), pem, pqc);
    const h1 = dh("ElysiumX2/HybridSig/v1", r.signature.suiteId, pqc, msg);
    const edOk = crypto.verify(null, h1, crypto.createPublicKey(pem), Buffer.from(r.signature.classicalSigBase64, "base64"));
    const h2 = dh("ElysiumX2/HybridSig/ML-DSA-65/v2", h1, Buffer.from(r.signature.classicalSigBase64, "base64"));
    const mlOk = crypto.verify(null, h2, crypto.createPublicKey({ key: Buffer.from(pqc, "hex"), format: "der", type: "spki" }), Buffer.from(r.signature.pqcSignatureHex, "hex"));
    const expDig = dh("ElysiumX2/DNIS/ContainerRoleDigest/v1", msg.toString("hex"), r.signature.classicalSigBase64, r.signature.pqcSignatureHex, r.ircCrossSignature ? r.ircCrossSignature.ed25519SignatureBase64 : "", r.ircCrossSignature?.mlDsaSignatureHex ?? "").toString("hex");
    if (!edOk || !mlOk || expDig !== r.recordDigestHex) process.exit(1);
    console.log(r.role + "/" + r.mode + " at " + r.nodeAddress);
  ' "$UNIFIED_ROOT" 2>/dev/null)" && [ -n "$ASSIGNED_INFO" ]; then
    echo "[irc-install] This container is cryptographically already assigned: $ASSIGNED_INFO"
    exit 0
  else
    echo "[irc-install] ERROR: Existing container-role.json failed hybrid cryptographic verification (fail-closed for this container only)." >&2
    exit 1
  fi
fi
umask 077
mkdir -p "$BASE_DIR" "$DATA_DIR/bin" "$DATA_DIR/data" "$DATA_DIR/keys" "$DATA_DIR/logs" "$DATA_DIR/tmp"
chmod 700 "$DATA_DIR" "$DATA_DIR/data" "$DATA_DIR/keys" "$DATA_DIR/logs"
if command -v busybox >/dev/null 2>&1; then
  ln -sf "$(command -v busybox)" "$DATA_DIR/bin/busybox"
fi

# 2. Clone / update or copy local source
if [ -n "$SOURCE_DIR" ]; then
  log "Syncing from local source: $SOURCE_DIR"
  mkdir -p "$INSTALL_REPO_DIR"
  if command -v rsync >/dev/null 2>&1; then
    rsync -a --delete --exclude '.git' "$SOURCE_DIR/" "$INSTALL_REPO_DIR/"
  else
    rm -rf "$INSTALL_REPO_DIR"
    mkdir -p "$INSTALL_REPO_DIR"
    cp -R "$SOURCE_DIR/." "$INSTALL_REPO_DIR/"
    rm -rf "$INSTALL_REPO_DIR/.git"
  fi
else
  if [ -d "$INSTALL_REPO_DIR/.git" ]; then
    log "Updating existing repo in $INSTALL_REPO_DIR..."
    git -C "$INSTALL_REPO_DIR" fetch --depth 1 origin main && git -C "$INSTALL_REPO_DIR" reset --hard origin/main
  else
    log "Cloning $REPO_URL into $INSTALL_REPO_DIR..."
    rm -rf "$INSTALL_REPO_DIR"
    git clone --depth 1 "$REPO_URL" "$INSTALL_REPO_DIR"
  fi
fi

# 3. Build Rust core binary if not already present
cd "$INSTALL_REPO_DIR"
RUST_BIN="$INSTALL_REPO_DIR/rust-core/target/release/dnis-irc-core"
if [ ! -x "$RUST_BIN" ]; then
  command -v cargo >/dev/null 2>&1 || { log "ERROR: Rust/cargo is required to build rust-core."; exit 1; }
  log "Building memory-safe Rust IRC core..."
  cargo build --release --manifest-path rust-core/Cargo.toml
fi

# 4. Place exported host root-certificate keys if provided
if [ -n "$KEYS_DIR" ] && [ -d "$KEYS_DIR" ]; then
  log "Placing keys from $KEYS_DIR into $DATA_DIR/keys (mode 0600)..."
  for f in "$KEYS_DIR"/*; do
    [ -f "$f" ] || continue
    cp "$f" "$DATA_DIR/keys/$(basename "$f")"
    chmod 600 "$DATA_DIR/keys/$(basename "$f")"
  done
fi

# 5. Write deterministic runner script
NODE_BIN="$(command -v node)"
RUN_SCRIPT="$DATA_DIR/run-irc-daemon.sh"
{
  printf '#!%s\n' "$(runner_shell)"
  printf 'set -eu\n'
  printf 'export DNIS_ROUTER_URL=%s\n' "$(sh_quote "$ROUTER_URL")"
  printf 'export DNIS_IRC_DATA_DIR=%s\n' "$(sh_quote "$DATA_DIR/data")"
  printf 'export DNIS_IRC_KEYS_DIR=%s\n' "$(sh_quote "$DATA_DIR/keys")"
  printf 'export DNIS_IRC_AUTO_RECOVERY=%s\n' "$(sh_quote "$AUTO_RECOVERY")"
  printf 'exec %s %s --host 127.0.0.1 --port %s --label %s --data-dir %s --keys-dir %s --router-url %s\n' \
    "$(sh_quote "$NODE_BIN")" "$(sh_quote "$INSTALL_REPO_DIR/web/src/cli.js")" "$(sh_quote "$PORT")" "$(sh_quote "$LABEL")" "$(sh_quote "$DATA_DIR/data")" "$(sh_quote "$DATA_DIR/keys")" "$(sh_quote "$ROUTER_URL")"
} > "$RUN_SCRIPT"
chmod 700 "$RUN_SCRIPT"

# 6. Install auto-start service per platform
install_autostart() {
  case "$PLATFORM" in
    termux)
      if [ -n "${PREFIX:-}" ]; then
        svc_dir="$PREFIX/var/service/elysiumx2-dnis-irc-$LABEL"
        mkdir -p "$svc_dir/log"
        printf '#!/data/data/com.termux/files/usr/bin/sh\nexec %s\n' "$RUN_SCRIPT" > "$svc_dir/run"
        chmod 700 "$svc_dir/run"
      fi
      mkdir -p "$HOME/.termux/boot"
      printf '#!/data/data/com.termux/files/usr/bin/sh\ntermux-wake-lock || true\nnohup %s > %s/logs/irc.log 2>&1 &\n' "$RUN_SCRIPT" "$DATA_DIR" > "$HOME/.termux/boot/elysiumx2-dnis-irc-$LABEL.sh"
      chmod 700 "$HOME/.termux/boot/elysiumx2-dnis-irc-$LABEL.sh"
      log "Installed Termux service + Termux:Boot hook."
      ;;
    macos)
      plist_dir="$HOME/Library/LaunchAgents"
      plist="$plist_dir/io.elysiumx2.dnis-irc.$LABEL.plist"
      mkdir -p "$plist_dir"
      cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>io.elysiumx2.dnis-irc.$LABEL</string>
  <key>ProgramArguments</key><array><string>$RUN_SCRIPT</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$DATA_DIR/logs/irc.log</string>
  <key>StandardErrorPath</key><string>$DATA_DIR/logs/irc.log</string>
</dict></plist>
PLIST
      if [ "$NO_AUTOSTART" -eq 0 ] && command -v launchctl >/dev/null 2>&1; then
        launchctl unload "$plist" 2>/dev/null || true
        launchctl load "$plist" 2>/dev/null || true
      fi
      log "Installed macOS LaunchAgent: $plist"
      ;;
    alpine)
      log "iSH/Alpine detected: wrote runner $RUN_SCRIPT"
      ;;
    *)
      unit_dir="$HOME/.config/systemd/user"
      unit_file="$unit_dir/elysiumx2-dnis-irc-$LABEL.service"
      mkdir -p "$unit_dir"
      cat > "$unit_file" <<UNIT
[Unit]
Description=ElysiumX2 DNIS IRC BusyBox Container Daemon ($LABEL)
After=network-online.target

[Service]
Type=simple
ExecStart=$RUN_SCRIPT
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
UNIT
      if [ "$NO_AUTOSTART" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && systemctl --user status >/dev/null 2>&1; then
        systemctl --user daemon-reload || true
        systemctl --user enable "elysiumx2-dnis-irc-$LABEL.service" || true
      fi
      log "Installed systemd --user unit: $unit_file"
      ;;
  esac
}

install_autostart

# 7. Idempotent start
PID_FILE="$DATA_DIR/daemon.pid"
if [ -f "$PID_FILE" ]; then
  OLD_PID="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
    log "Stopping previous IRC daemon PID $OLD_PID for clean idempotent restart..."
    kill "$OLD_PID" 2>/dev/null || true
    sleep 1
  fi
fi

log "Starting isolated BusyBox IRC daemon on 127.0.0.1:$PORT..."
nohup "$RUN_SCRIPT" > "$DATA_DIR/logs/irc.log" 2>&1 </dev/null &
NEW_PID="$!"
printf '%s\n' "$NEW_PID" > "$PID_FILE"
chmod 600 "$PID_FILE"

# 8. Wait for GET /health 200
HEALTH_URL="http://127.0.0.1:$PORT/health"
HEALTH_JSON=""
i=1
while [ "$i" -le 30 ]; do
  if HEALTH_JSON="$(curl -fsS --max-time 2 "$HEALTH_URL" 2>/dev/null)"; then
    if printf '%s' "$HEALTH_JSON" | grep -q '"ok":true'; then
      break
    fi
  fi
  HEALTH_JSON=""
  sleep 1
  i=$((i + 1))
done

if [ -z "$HEALTH_JSON" ]; then
  log "ERROR: DNIS IRC daemon failed to answer 200 OK on $HEALTH_URL within 30s."
  tail -n 30 "$DATA_DIR/logs/irc.log" >&2 || true
  exit 1
fi

log "SUCCESS: DNIS IRC daemon is LIVE (PID $NEW_PID) at $HEALTH_URL"
log "Health: $HEALTH_JSON"
