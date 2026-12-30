/**
 * ElysiumX2 DNIS IRC — Wizard Complete Script generator (setup daemon for an
 * isolated IRC container).
 *
 * Mirrors the DNIS BusyBox container wizard: the browser only PREPARES the IRC
 * host parameters, root certificate and private key. The single self-contained
 * script produced here is what the user pastes into their own terminal
 * (Termux on Android, iSH Shell on iOS, Terminal on macOS, PowerShell or WSL2 on
 * Windows). It acts as a setup daemon for an isolated IRC container earmarked
 * exclusively for IRC chats at ~/.elysiumx2-dnis-irc-container/<label>/ :
 * it installs dependencies, imports https://github.com/mickpister/elysiumx2-dnis-irc
 * into that container root, isolates the root certificate/private key and the
 * optional Auto-Recovery chat-snapshot.json inside the container sandbox, and
 * runs the prepackaged IRC service inside it on 127.0.0.1:<port> (default 17780).
 */

import crypto from "node:crypto";

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/**
 * Standard Bitcoin Base58 encoding, byte-identical to Rust's bs58::encode:
 * every leading 0x00 byte is preserved as a leading '1' character.
 */
export function base58Encode(bytes) {
  const buf = Buffer.from(bytes);
  let leadingZeros = 0;
  while (leadingZeros < buf.length && buf[leadingZeros] === 0) leadingZeros++;
  let n = buf.length ? BigInt("0x" + buf.toString("hex")) : 0n;
  let out = "";
  while (n > 0n) {
    out = BASE58_ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  return "1".repeat(leadingZeros) + out;
}

/**
 * Canonical elysium-irc://<label>.<id> address for a PKCS#8 Ed25519 private key PEM,
 * identical to the Rust core derivation:
 * base58(SHA3-256("elysium-irc-address-v1:" || pubkey || ":" || label))[0..14].
 * Returns null when the PEM is not a parseable Ed25519 PKCS#8 key.
 */
export function deriveIrcHostAddressFromPrivateKeyPem(privateKeyPem, label) {
  try {
    const key = crypto.createPrivateKey(String(privateKeyPem));
    if (key.asymmetricKeyType !== "ed25519") return null;
    const pub = crypto.createPublicKey(key).export({ type: "spki", format: "der" }).subarray(-32);
    const cleanLabel = sanitizeIrcLabel(label);
    const digest = crypto
      .createHash("sha3-256")
      .update(Buffer.concat([Buffer.from("elysium-irc-address-v1:"), pub, Buffer.from(":"), Buffer.from(cleanLabel)]))
      .digest();
    return "elysium-irc://" + cleanLabel + "." + base58Encode(digest).slice(0, 14);
  } catch {
    return null;
  }
}

export const IRC_WIZARD_PLATFORMS = ["termux", "ish", "macos", "windows-ps", "windows-wsl"];
export const DNIS_IRC_REPO_URL = "https://github.com/mickpister/elysiumx2-dnis-irc.git";
export const IRC_CONTAINER_ROOT_DIRNAME = ".elysiumx2-dnis-irc-container";
export const DEFAULT_IRC_PORT = 17780;

export const IRC_CLIPBOARD_SECURITY_WARNING =
  "Security Warning: this script auto-installs your root certificate and private key. Before copy-pasting, go offline; after pasting, clear clipboard cache (and your keyboard / OS clipboard history).";

export const IRC_PREPARATION_NOTICE =
  "The browser only prepares the IRC host parameters, root certificate and private key. Nothing is installed, built or running on this device until you run the IRC Wizard Complete Script in your terminal.";

const PLATFORM_INFO = {
  termux: { platformLabel: "Android - Termux", shellName: "Termux", ext: ".sh" },
  ish: { platformLabel: "iOS - iSH Shell (Alpine)", shellName: "iSH Shell", ext: ".sh" },
  macos: { platformLabel: "macOS - Terminal (zsh/bash)", shellName: "Terminal", ext: ".sh" },
  "windows-ps": { platformLabel: "Windows - PowerShell", shellName: "PowerShell", ext: ".ps1" },
  "windows-wsl": { platformLabel: "Windows - WSL2 Bash", shellName: "WSL2 Bash", ext: ".sh" }
};

const HEREDOC_MARK = "ELYSIUM_IRC_EOF";

export function sanitizeIrcLabel(label) {
  const clean = String(label ?? "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  return clean || "elysium-hub";
}

function normalizePem(pem, kind, required) {
  const body = String(pem ?? "").replace(/\r\n/g, "\n").trim();
  if (!body) {
    if (required) throw new Error(kind + " PEM is required");
    return "";
  }
  if (!/-----BEGIN [A-Z0-9 ]+-----/.test(body) || !/-----END [A-Z0-9 ]+-----/.test(body)) {
    throw new Error(kind + " must be PEM encoded");
  }
  if (body.includes(HEREDOC_MARK)) {
    throw new Error(kind + " contains a reserved marker");
  }
  if (/['"$]/.test(body)) throw new Error(kind + " contains invalid characters");
  return body + "\n";
}

function normalizeHostAddress(addr, label) {
  const v = String(addr ?? "").trim();
  if (!v) return "elysium-irc://" + label + ".<assigned-on-first-start>";
  if (!/^elysium-irc:\/\/[a-z0-9-]{1,32}\.[1-9A-HJ-NP-Za-km-z]{1,64}$/.test(v)) {
    throw new Error("hostAddress must be an elysium-irc://<label>.<base58id> address");
  }
  return v;
}

function normalize(params) {
  const platform = params.platform;
  if (!IRC_WIZARD_PLATFORMS.includes(platform)) {
    throw new Error("Unsupported IRC wizard platform: " + String(platform));
  }
  const label = sanitizeIrcLabel(params.label);
  const rawPort = params.port ?? DEFAULT_IRC_PORT;
  const port = Number.isInteger(rawPort) && rawPort > 0 && rawPort < 65536 ? rawPort : DEFAULT_IRC_PORT;
  const rootPrivateKeyPem = normalizePem(params.rootPrivateKeyPem, "Root private key", false);
  const rootCertPem = normalizePem(params.rootCertPem, "Root certificate", false);
  let hostAddress = normalizeHostAddress(params.hostAddress, label);
  const derived = rootPrivateKeyPem ? deriveIrcHostAddressFromPrivateKeyPem(rootPrivateKeyPem, label) : null;
  if (derived) {
    // The wizard's hostAddress must equal the core's canonical root-key address.
    if (!hostAddress.includes("<") && hostAddress !== derived) {
      throw new Error("hostAddress " + hostAddress + " does not match the canonical root-key address " + derived);
    }
    hostAddress = derived;
  }
  if (derived && rootCertPem) {
    try {
      const certPub = rootCertPem.includes("BEGIN CERTIFICATE")
        ? new crypto.X509Certificate(rootCertPem).publicKey
        : crypto.createPublicKey(rootCertPem);
      const keyPub = crypto.createPublicKey(crypto.createPrivateKey(rootPrivateKeyPem));
      const a = certPub.export({ type: "spki", format: "der" });
      const b = keyPub.export({ type: "spki", format: "der" });
      if (!a.equals(b)) throw new Error("Root certificate public key does not match the root private key");
    } catch (e) {
      if (/does not match/.test(e.message)) throw e;
      // Unparseable placeholder certs are left to the core's fail-closed check.
    }
  }
  return {
    platform,
    label,
    port,
    hostAddress,
    rootCertPem,
    rootPrivateKeyPem,
    autoRecovery: params.autoRecovery === true,
    repoUrl: DNIS_IRC_REPO_URL
  };
}

function unixDeps(platform) {
  switch (platform) {
    case "termux":
      return [
        "pkg update -y || true",
        "pkg install -y git nodejs-lts rust curl || pkg install -y git nodejs rust curl"
      ];
    case "ish":
      return ["apk update || true", "apk add --no-cache git nodejs npm cargo rust curl bash coreutils"];
    case "macos":
      return [
        "if ! command -v brew >/dev/null 2>&1; then",
        '  echo "Homebrew not found. Install it from https://brew.sh and re-run this script." >&2',
        "  exit 1",
        "fi",
        "command -v git >/dev/null 2>&1 || brew install git",
        "command -v node >/dev/null 2>&1 || brew install node",
        "command -v cargo >/dev/null 2>&1 || brew install rust"
      ];
    case "windows-wsl":
    default:
      return [
        "sudo apt-get update -y || true",
        "sudo apt-get install -y git nodejs npm cargo rustc curl ca-certificates build-essential || true",
        "if ! command -v cargo >/dev/null 2>&1; then",
        '  curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y',
        '  . "$HOME/.cargo/env"',
        "fi",
        "if ! command -v node >/dev/null 2>&1; then",
        '  echo "Node.js 24+ is required. Install it (e.g. via nvm or NodeSource) and re-run." >&2',
        "fi"
      ];
  }
}

function unixClipboardClear(platform) {
  const remind = 'echo "Also clear your keyboard / operating-system clipboard history."';
  switch (platform) {
    case "termux":
      return ['if command -v termux-clipboard-set >/dev/null 2>&1; then termux-clipboard-set "" 2>/dev/null || true; fi', remind];
    case "macos":
      return ["pbcopy < /dev/null 2>/dev/null || true", remind];
    case "windows-wsl":
      return [
        "(printf '' | clip.exe) >/dev/null 2>&1 || true",
        "powershell.exe -NoProfile -Command 'Set-Clipboard -Value $null' >/dev/null 2>&1 || true",
        remind
      ];
    case "ish":
    default:
      return ["# iSH has no clipboard command; clear the iOS clipboard manually.", remind];
  }
}

function heredocUnix(target, body) {
  return ["cat > \"" + target + "\" <<'" + HEREDOC_MARK + "'", ...body.replace(/\n$/, "").split("\n"), HEREDOC_MARK];
}

function manifestLines(n) {
  return [
    "{",
    '  "schema": "elysiumx2-dnis-irc-container/1",',
    '  "purpose": "isolated container earmarked exclusively for IRC chats",',
    '  "label": "' + n.label + '",',
    '  "hostAddress": "' + n.hostAddress + '",',
    '  "networkIntegrationId": "' + n.hostAddress + '",',
    '  "service": "irc",',
    '  "protocol": "elysium-irc",',
    '  "busyboxRoot": "busybox-root/",',
    '  "isolatedFrom": "~/.elysiumx2-dnis/<label> (Linux/web DNIS container: separate filesystem, keys, memory and privileges)",',
    '  "dnisRouter": "http://127.0.0.1:17777/api/register-service",',
    '  "port": ' + n.port + ",",
    '  "autoRecovery": ' + (n.autoRecovery ? "true" : "false") + ",",
    '  "soleAdmin": "SOLE_ROOT_CERT_HOST_ONLY:NO_SUBORDINATE_ADMINS"',
    "}"
  ];
}

function unixBusyboxEnv(n) {
  const platform = n.platform;
  const lines = [];
  const install =
    platform === "termux" ? 'command -v busybox >/dev/null 2>&1 || pkg install -y busybox || true'
    : platform === "ish" ? 'command -v busybox >/dev/null 2>&1 || apk add --no-cache busybox || true'
    : platform === "macos" ? 'command -v busybox >/dev/null 2>&1 || brew install busybox >/dev/null 2>&1 || true'
    : 'command -v busybox >/dev/null 2>&1 || sudo apt-get install -y busybox || true';
  lines.push(
    'step "1b/8 Setting up the IRC container\'s own isolated BusyBox environment at $BUSYBOX_ROOT"',
    'mkdir -p "$BUSYBOX_ROOT/bin" "$BUSYBOX_ROOT/sbin" "$BUSYBOX_ROOT/usr/bin" "$BUSYBOX_ROOT/tmp" "$BUSYBOX_ROOT/etc" "$BUSYBOX_ROOT/home/irc"',
    'chmod 700 "$BUSYBOX_ROOT"',
    install,
    'BUSYBOX_SRC="$(command -v busybox 2>/dev/null || true)"',
    'if [ -z "$BUSYBOX_SRC" ] && [ -x /bin/busybox ]; then BUSYBOX_SRC=/bin/busybox; fi',
    'if [ -n "$BUSYBOX_SRC" ]; then',
    '  cp -f "$BUSYBOX_SRC" "$BUSYBOX_ROOT/bin/busybox"',
    '  chmod 700 "$BUSYBOX_ROOT/bin/busybox"',
    '  for applet in $("$BUSYBOX_ROOT/bin/busybox" --list 2>/dev/null); do',
    '    case "$applet" in busybox|"") ;; *) ln -sf busybox "$BUSYBOX_ROOT/bin/$applet" ;; esac',
    '  done',
    '  BUSYBOX_MODE="busybox"',
    '  echo "BusyBox installed into the IRC container: $BUSYBOX_ROOT/bin/busybox ($("$BUSYBOX_ROOT/bin/busybox" | head -n 1))"'
  );
  if (platform === "macos") {
    lines.push(
      'elif command -v sandbox-exec >/dev/null 2>&1; then',
      '  BUSYBOX_MODE="macos-sandbox-fallback"',
      '  echo "BusyBox is not installed on this Mac: using the native macOS sandbox-exec launch sandbox for the IRC container instead (install BusyBox with: brew install busybox)."'
    );
  }
  lines.push(
    'else',
    '  BUSYBOX_MODE="native-fallback"',
    '  echo "BusyBox is not available: the IRC container runs in its own isolated directory sandbox (native fallback)."',
    'fi'
  );
  if (platform === "macos") {
    lines.push(
      '# Native macOS launch sandbox profile: the IRC daemon may only write inside its own IRC container.',
      'cat > "$CONTAINER_ROOT/irc-sandbox.sb" <<\'ELYSIUM_IRC_SB\'',
      '(version 1)',
      '(allow default)',
      '(deny file-write*)',
      '(allow file-write* (subpath (param "IRC_ROOT")))',
      '(allow file-write* (literal "/dev/null") (literal "/dev/tty") (literal "/dev/stdout") (literal "/dev/stderr"))',
      'ELYSIUM_IRC_SB'
    );
  }
  lines.push(
    'cat > "$BUSYBOX_ROOT/etc/irc-container-env" <<EOF',
    '# IRC-specific BusyBox container environment (separate from the Linux/web DNIS container)',
    'IRC_CONTAINER_ROOT=$CONTAINER_ROOT',
    'IRC_NETWORK_INTEGRATION_ID=' + n.hostAddress,
    'IRC_SERVICE=irc',
    'IRC_PROTOCOL=elysium-irc',
    'BUSYBOX_MODE=$BUSYBOX_MODE',
    'HOME=$BUSYBOX_ROOT/home/irc',
    'TMPDIR=$BUSYBOX_ROOT/tmp',
    'EOF',
    'chmod 600 "$BUSYBOX_ROOT/etc/irc-container-env"',
    ''
  );
  return lines;
}

function unixScript(n) {
  const lines = [
    "#!/bin/sh",
    "# ============================================================================",
    "# ElysiumX2 DNIS IRC - Wizard Complete Script (" + PLATFORM_INFO[n.platform].platformLabel + ")",
    "# Setup daemon for an isolated IRC container earmarked exclusively for IRC chats.",
    "# Host address : " + n.hostAddress,
    "# Container    : $HOME/" + IRC_CONTAINER_ROOT_DIRNAME + "/" + n.label + "/",
    "# IRC service  : http://127.0.0.1:" + n.port + " (separate from the DNIS web container on 17777)",
    "# Auto-Recovery: " + (n.autoRecovery ? "ON (signed chat-snapshot.json container snapshots)" : "OFF (volatile chat by default)"),
    "#",
    "# The ElysiumX2 browser only PREPARED these parameters. This script installs",
    "# dependencies, imports the IRC repository into the isolated container root,",
    "# isolates the root certificate/private key and snapshots inside the container",
    "# sandbox, builds dnis-irc-core and starts the prepackaged IRC service.",
    "# Re-running it is safe: existing keys and snapshots are kept, the repo is updated.",
    "#",
    "# SECURITY WARNING: this script auto-installs your root certificate and private key.",
    "# Before copy-pasting, go offline; after pasting, clear clipboard cache.",
    "# ============================================================================",
    "set -eu",
    "",
    'step() { printf "\\n==> %s\\n" "$1"; }',
    "",
    'LABEL="' + n.label + '"',
    'PORT="' + n.port + '"',
    'CONTAINER_ROOT="$HOME/' + IRC_CONTAINER_ROOT_DIRNAME + '/$LABEL"',
    'REPO_DIR="$CONTAINER_ROOT/repo"',
    'KEYS_DIR="$CONTAINER_ROOT/keys"',
    'DATA_DIR="$CONTAINER_ROOT/data"',
    'LOG_DIR="$CONTAINER_ROOT/logs"',
    'RUN_DIR="$CONTAINER_ROOT/run"',
    "",
    'step "1/8 Creating the isolated IRC container root at $CONTAINER_ROOT"',
    'mkdir -p "$REPO_DIR" "$KEYS_DIR" "$DATA_DIR" "$LOG_DIR" "$RUN_DIR"',
    'chmod 700 "$CONTAINER_ROOT" "$KEYS_DIR" "$DATA_DIR"',
    'BUSYBOX_ROOT="$CONTAINER_ROOT/busybox-root"',
    "",
    ...unixBusyboxEnv(n),
    "cat > \"$CONTAINER_ROOT/container.json\" <<'" + HEREDOC_MARK + "'",
    ...manifestLines(n),
    HEREDOC_MARK,
    "",
    'step "2/8 Installing dependencies (git, nodejs, Rust/cargo)"',
    ...unixDeps(n.platform),
    'if ! command -v cargo >/dev/null 2>&1 && [ -f "$HOME/.cargo/env" ]; then . "$HOME/.cargo/env"; fi',
    "",
    'step "3/8 Importing ' + n.repoUrl + ' into the container"',
    'if [ -d "$REPO_DIR/.git" ]; then',
    '  git -C "$REPO_DIR" fetch --all --prune && git -C "$REPO_DIR" reset --hard origin/main',
    "else",
    '  rm -rf "$REPO_DIR"',
    '  git clone --branch main "' + n.repoUrl + '" "$REPO_DIR"',
    "fi",
    "",
    'step "4/8 Building dnis-irc-core (Rust release)"',
    '( cd "$REPO_DIR" && cargo build --release --manifest-path rust-core/Cargo.toml )',
    ""
  ];

  lines.push('step "5/8 Installing the host root certificate and private key inside the container (chmod 600)"');
  if (n.rootCertPem) {
    lines.push(...heredocUnix("$KEYS_DIR/host_root_cert.pem", n.rootCertPem));
    lines.push('chmod 600 "$KEYS_DIR/host_root_cert.pem"');
  } else {
    lines.push('echo "No root certificate supplied: the IRC core generates and persists its own root identity in $DATA_DIR on first start."');
  }
  if (n.rootPrivateKeyPem) {
    lines.push(...heredocUnix("$KEYS_DIR/host_root_private_key.pem", n.rootPrivateKeyPem));
    lines.push('chmod 600 "$KEYS_DIR/host_root_private_key.pem"');
  } else {
    lines.push('echo "No root private key supplied: the IRC core generates its own Ed25519 root key (stored 0600 in $DATA_DIR)."');
  }
  lines.push('step "5b/8 Clearing the clipboard after the private key was written"');
  lines.push(...unixClipboardClear(n.platform));
  lines.push(
    "",
    'step "6/8 Writing the container launcher (runs the prepackaged IRC service inside the sandbox)"',
    "cat > \"$CONTAINER_ROOT/start-irc.sh\" <<'" + HEREDOC_MARK + "'",
    "#!/bin/sh",
    "set -eu",
    'CONTAINER_ROOT="$(cd "$(dirname "$0")" && pwd)"',
    "export HOST=127.0.0.1",
    'export PORT="@@PORTDEFAULT@@"',
    'export DNIS_IRC_LABEL="' + n.label + '"',
    'export DNIS_IRC_STATE_DIR="$CONTAINER_ROOT/data"',
    'export DNIS_IRC_KEYS_DIR="$CONTAINER_ROOT/keys"',
    'export DNIS_IRC_AUTO_RECOVERY="' + (n.autoRecovery ? "1" : "0") + '"',
    'export DNIS_IRC_CORE_BIN="$CONTAINER_ROOT/repo/rust-core/target/release/dnis-irc-core"',
    'export DNIS_IRC_BUSYBOX_ROOT="$CONTAINER_ROOT/busybox-root"',
    'export DNIS_ROUTER_URL="@@ROUTERDEFAULT@@"',
    "# Run inside this IRC container's own BusyBox environment (isolated from the Linux/web DNIS container).",
    'if [ -x "$DNIS_IRC_BUSYBOX_ROOT/bin/busybox" ]; then',
    '  export PATH="$DNIS_IRC_BUSYBOX_ROOT/bin:$PATH"',
    '  export TMPDIR="$DNIS_IRC_BUSYBOX_ROOT/tmp"',
    'fi',
    'cd "$CONTAINER_ROOT/repo"',
    'if [ ! -x "$DNIS_IRC_BUSYBOX_ROOT/bin/busybox" ] && command -v sandbox-exec >/dev/null 2>&1 && [ -f "$CONTAINER_ROOT/irc-sandbox.sb" ]; then',
    '  exec sandbox-exec -D IRC_ROOT="$CONTAINER_ROOT" -f "$CONTAINER_ROOT/irc-sandbox.sb" node web/src/cli.js "$@"',
    'fi',
    'exec node web/src/cli.js "$@"',
    HEREDOC_MARK,
    'chmod 700 "$CONTAINER_ROOT/start-irc.sh"',
    "cat > \"$CONTAINER_ROOT/stop-irc.sh\" <<'" + HEREDOC_MARK + "'",
    "#!/bin/sh",
    'CONTAINER_ROOT="$(cd "$(dirname "$0")" && pwd)"',
    'if [ -f "$CONTAINER_ROOT/run/irc.pid" ]; then',
    '  kill "$(cat "$CONTAINER_ROOT/run/irc.pid")" 2>/dev/null || true',
    '  rm -f "$CONTAINER_ROOT/run/irc.pid"',
    '  echo "DNIS IRC container stopped."',
    "else",
    '  echo "DNIS IRC container is not running."',
    "fi",
    HEREDOC_MARK,
    'chmod 700 "$CONTAINER_ROOT/stop-irc.sh"',
    "",
    'step "7/8 Starting the separate IRC daemon on 127.0.0.1:$PORT"',
    'if [ -f "$RUN_DIR/irc.pid" ] && kill -0 "$(cat "$RUN_DIR/irc.pid")" 2>/dev/null; then',
    '  echo "IRC daemon already running (pid $(cat "$RUN_DIR/irc.pid")); restarting to apply updates."',
    '  sh "$CONTAINER_ROOT/stop-irc.sh" >/dev/null 2>&1 || true',
    "  sleep 1",
    "fi",
    'PORT="$PORT" nohup sh "$CONTAINER_ROOT/start-irc.sh" > "$LOG_DIR/irc.log" 2>&1 &',
    'echo $! > "$RUN_DIR/irc.pid"',
    "i=0",
    "while [ $i -lt 30 ]; do",
    '  if curl -fsS "http://127.0.0.1:$PORT/api/identity" >/dev/null 2>&1; then break; fi',
    "  i=$((i + 1)); sleep 1",
    "done",
    'chmod 600 "$DATA_DIR"/* 2>/dev/null || true',
    "",
    'step "8/8 Done"',
    'echo "Isolated IRC container : $CONTAINER_ROOT"',
    'echo "Root keys (isolated)   : $KEYS_DIR"',
    'echo "Container data         : $DATA_DIR (root identity; chat-snapshot.json when Auto-Recovery/Manual Save is used)"',
    'echo "Prepackaged IRC site   : http://127.0.0.1:$PORT"',
    'echo "Host Auth              : root-certificate challenge-response in the web UI (no plaintext unlock token is logged)"',
    'echo "Stop later with        : sh $CONTAINER_ROOT/stop-irc.sh"',
    'echo "Start later with       : sh $CONTAINER_ROOT/start-irc.sh"',
    ""
  );
  return lines.join("\n")
    .replace("@@PORTDEFAULT@@", "$" + "{PORT:-" + n.port + "}")
    .replace("@@ROUTERDEFAULT@@", "$" + "{DNIS_ROUTER_URL:-http://127.0.0.1:17777}");
}

function psHereString(target, body) {
  return ["@'", ...body.replace(/\n$/, "").split("\n"), "'@ | Set-Content -LiteralPath " + target + " -Encoding ascii"].join("\n");
}

function psScript(n) {
  const lines = [
    "# ============================================================================",
    "# ElysiumX2 DNIS IRC - Wizard Complete Script (" + PLATFORM_INFO[n.platform].platformLabel + ")",
    "# Setup daemon for an isolated IRC container earmarked exclusively for IRC chats.",
    "# Host address : " + n.hostAddress,
    "# Container    : %USERPROFILE%\\" + IRC_CONTAINER_ROOT_DIRNAME + "\\" + n.label + "\\",
    "# IRC service  : http://127.0.0.1:" + n.port + " (separate from the DNIS web container on 17777)",
    "# Auto-Recovery: " + (n.autoRecovery ? "ON (signed chat-snapshot.json container snapshots)" : "OFF (volatile chat by default)"),
    "#",
    "# SECURITY WARNING: this script auto-installs your root certificate and private key.",
    "# Before copy-pasting, go offline; after pasting, clear clipboard cache.",
    "# ============================================================================",
    '$ErrorActionPreference = "Stop"',
    'function Step([string]$m) { Write-Host ""; Write-Host "==> $m" }',
    "",
    '$Label = "' + n.label + '"',
    "$Port = " + n.port,
    '$ContainerRoot = Join-Path $env:USERPROFILE "' + IRC_CONTAINER_ROOT_DIRNAME + '\\$Label"',
    '$RepoDir = Join-Path $ContainerRoot "repo"',
    '$KeysDir = Join-Path $ContainerRoot "keys"',
    '$DataDir = Join-Path $ContainerRoot "data"',
    '$LogDir  = Join-Path $ContainerRoot "logs"',
    '$RunDir  = Join-Path $ContainerRoot "run"',
    "",
    'Step "1/8 Creating the isolated IRC container root at $ContainerRoot"',
    "foreach ($d in @($ContainerRoot, $RepoDir, $KeysDir, $DataDir, $LogDir, $RunDir)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }",
    "# Restrict the container sandbox (keys + data) to the current user only.",
    'foreach ($d in @($ContainerRoot, $KeysDir, $DataDir)) { icacls $d /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null }',
    "$manifest = @'",
    ...manifestLines(n),
    "'@",
    '$manifest | Set-Content -LiteralPath (Join-Path $ContainerRoot "container.json") -Encoding ascii',
    "",    "",
    'Step "1b/8 Setting up the IRC container\'s own isolated BusyBox environment"',
    '$BusyboxRoot = Join-Path $ContainerRoot "busybox-root"',
    'foreach ($d in @("bin", "tmp", "etc", "home\\irc")) { New-Item -ItemType Directory -Force -Path (Join-Path $BusyboxRoot $d) | Out-Null }',
    '$BusyboxMode = "native-fallback"',
    '$bb = Get-Command busybox.exe -ErrorAction SilentlyContinue',
    'if (-not $bb) { $bb = Get-Command busybox -ErrorAction SilentlyContinue }',
    'if ($bb) {',
    '  Copy-Item -LiteralPath $bb.Source -Destination (Join-Path $BusyboxRoot "bin\\busybox.exe") -Force',
    '  $BusyboxMode = "busybox"',
    '  Write-Host "BusyBox installed into the IRC container: $BusyboxRoot\\bin\\busybox.exe"',
    '}',
    'if ($BusyboxMode -eq "native-fallback") { Write-Host "BusyBox is not available on this Windows host: the IRC container runs in its own isolated directory sandbox (native fallback). For BusyBox isolation use the WSL2 wizard." }',
    '$bbEnv = @"',
    '# IRC-specific BusyBox container environment (separate from the Linux/web DNIS container)',
    'IRC_CONTAINER_ROOT=$ContainerRoot',
    ('IRC_NETWORK_INTEGRATION_ID=' + n.hostAddress),
    'IRC_SERVICE=irc',
    'IRC_PROTOCOL=elysium-irc',
    'BUSYBOX_MODE=$BusyboxMode',
    '"@',
    '$bbEnv | Set-Content -LiteralPath (Join-Path $BusyboxRoot "etc\\irc-container-env") -Encoding ascii',

    'Step "2/8 Installing dependencies (git, nodejs, Rust/cargo)"',
    "function Has([string]$c) { return [bool](Get-Command $c -ErrorAction SilentlyContinue) }",
    'if (Has "winget") {',
    '  if (-not (Has "git"))   { winget install --id Git.Git -e --accept-source-agreements --accept-package-agreements }',
    '  if (-not (Has "node"))  { winget install --id OpenJS.NodeJS -e --accept-source-agreements --accept-package-agreements }',
    '  if (-not (Has "cargo")) { winget install --id Rustlang.Rustup -e --accept-source-agreements --accept-package-agreements }',
    "} else {",
    '  Write-Warning "winget not found: install Git, Node.js 24+ and Rust (rustup) manually, then re-run."',
    "}",
    '$env:Path = "$env:USERPROFILE\\.cargo\\bin;$env:ProgramFiles\\Git\\cmd;$env:ProgramFiles\\nodejs;" + $env:Path',
    "",
    'Step "3/8 Importing ' + n.repoUrl + ' into the container"',
    'if (Test-Path (Join-Path $RepoDir ".git")) {',
    "  git -C $RepoDir fetch --all --prune; git -C $RepoDir reset --hard origin/main",
    "} else {",
    "  if (Test-Path $RepoDir) { Remove-Item -Recurse -Force $RepoDir }",
    '  git clone --branch main "' + n.repoUrl + '" $RepoDir',
    "}",
    "",
    'Step "4/8 Building dnis-irc-core (Rust release)"',
    "Push-Location $RepoDir",
    "try { cargo build --release --manifest-path rust-core/Cargo.toml } finally { Pop-Location }",
    ""
  ];

  lines.push('Step "5/8 Installing the host root certificate and private key inside the container (icacls: current user only)"');
  if (n.rootCertPem) {
    lines.push(psHereString('(Join-Path $KeysDir "host_root_cert.pem")', n.rootCertPem));
    lines.push('icacls (Join-Path $KeysDir "host_root_cert.pem") /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null');
  } else {
    lines.push('Write-Host "No root certificate supplied: the IRC core generates and persists its own root identity in $DataDir on first start."');
  }
  if (n.rootPrivateKeyPem) {
    lines.push(psHereString('(Join-Path $KeysDir "host_root_private_key.pem")', n.rootPrivateKeyPem));
    lines.push('icacls (Join-Path $KeysDir "host_root_private_key.pem") /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null');
  } else {
    lines.push('Write-Host "No root private key supplied: the IRC core generates its own Ed25519 root key in $DataDir."');
  }
  lines.push('Step "5b/8 Clearing the clipboard after the private key was written"');
  lines.push("try { Set-Clipboard -Value $null } catch {}; try { cmd /c 'echo off | clip' } catch {}");
  lines.push('Write-Host "Also clear Windows clipboard history (Win+V -> Clear all)."');
  lines.push(
    "",
    'Step "6/8 Writing the container launcher (runs the prepackaged IRC service inside the sandbox)"',
    "$launcher = @'",
    "$ContainerRoot = Split-Path -Parent $MyInvocation.MyCommand.Path",
    '$env:HOST = "127.0.0.1"',
    'if (-not $env:PORT) { $env:PORT = "' + n.port + '" }',
    '$env:DNIS_IRC_LABEL = "' + n.label + '"',
    '$env:DNIS_IRC_STATE_DIR = Join-Path $ContainerRoot "data"',
    '$env:DNIS_IRC_KEYS_DIR = Join-Path $ContainerRoot "keys"',
    '$env:DNIS_IRC_AUTO_RECOVERY = "' + (n.autoRecovery ? "1" : "0") + '"',
    '$env:DNIS_IRC_CORE_BIN = Join-Path $ContainerRoot "repo\\rust-core\\target\\release\\dnis-irc-core.exe"',
    '$env:DNIS_IRC_BUSYBOX_ROOT = Join-Path $ContainerRoot "busybox-root"',
    'if (-not $env:DNIS_ROUTER_URL) { $env:DNIS_ROUTER_URL = "http://127.0.0.1:17777" }',
    'Set-Location (Join-Path $ContainerRoot "repo")',
    "node web/src/cli.js",
    "'@",
    '$launcher | Set-Content -LiteralPath (Join-Path $ContainerRoot "start-irc.ps1") -Encoding ascii',
    "",
    'Step "7/8 Starting the separate IRC daemon on 127.0.0.1:$Port"',
    '$pidFile = Join-Path $RunDir "irc.pid"',
    "if (Test-Path $pidFile) {",
    "  $old = Get-Process -Id ([int](Get-Content $pidFile)) -ErrorAction SilentlyContinue",
    '  if ($old) { Write-Host "IRC daemon already running; restarting to apply updates."; Stop-Process -Id $old.Id -Force }',
    "}",
    '$env:PORT = "$Port"',
    '$proc = Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $ContainerRoot "start-irc.ps1")) -WindowStyle Hidden -RedirectStandardOutput (Join-Path $LogDir "irc.log") -RedirectStandardError (Join-Path $LogDir "irc.err.log") -PassThru',
    "$proc.Id | Set-Content -LiteralPath $pidFile",
    "for ($i = 0; $i -lt 30; $i++) {",
    '  try { Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$Port/api/identity" | Out-Null; break } catch { Start-Sleep -Seconds 1 }',
    "}",
    "",
    'Step "8/8 Done"',
    'Write-Host "Isolated IRC container : $ContainerRoot"',
    'Write-Host "Root keys (isolated)   : $KeysDir"',
    'Write-Host "Container data         : $DataDir (root identity; chat-snapshot.json when Auto-Recovery/Manual Save is used)"',
    'Write-Host "Prepackaged IRC site   : http://127.0.0.1:$Port"',
    'Write-Host "Host Auth              : root-certificate challenge-response in the web UI (no plaintext unlock token is logged)"',
    'Write-Host "Stop later with        : Stop-Process -Id (Get-Content $pidFile)"',
    'Write-Host "Start later with       : powershell -ExecutionPolicy Bypass -File $ContainerRoot\\start-irc.ps1"',
    ""
  );
  return lines.join("\n");
}

export function ircContainerLayout(label, platform = "termux") {
  const l = sanitizeIrcLabel(label);
  const win = platform === "windows-ps";
  const home = win ? "%USERPROFILE%" : "~";
  const sep = win ? "\\" : "/";
  const root = [home, IRC_CONTAINER_ROOT_DIRNAME, l].join(sep);
  const j = (...parts) => [root, ...parts].join(sep);
  const lock = win ? "icacls: current user only" : "chmod 700 dir / 600 files";
  return [
    { item: "container-root", path: root + sep, permissions: win ? "icacls: current user only" : "chmod 700", purpose: "Isolated IRC container root, earmarked exclusively for IRC chats." },
    { item: "container-repo", path: j("repo") + sep, permissions: "user", purpose: "Imported https://github.com/mickpister/elysiumx2-dnis-irc (Rust core + prepackaged IRC site)." },
    { item: "root-certificate", path: j("keys", "host_root_cert.pem"), permissions: win ? "icacls: current user only" : "chmod 600", purpose: "Host root certificate of the sole IRC admin." },
    { item: "root-private-key", path: j("keys", "host_root_private_key.pem"), permissions: win ? "icacls: current user only" : "chmod 600", purpose: "Host root private key (never leaves the container sandbox)." },
    { item: "container-data", path: j("data") + sep, permissions: lock, purpose: "Core root identity (host_root_identity.json), signed chat-recovery.json, and optional Auto-Recovery chat-snapshot.json." },
    { item: "busybox-root", path: j("busybox-root") + sep, permissions: win ? "icacls: current user only" : "chmod 700", purpose: "The IRC container's own isolated BusyBox-backed environment (BusyBox binary + applets, IRC-specific environment file), separate from the Linux/web DNIS container." },
    { item: "launcher", path: j(win ? "start-irc.ps1" : "start-irc.sh"), permissions: win ? "user" : "chmod 700", purpose: "Starts the prepackaged IRC service inside the container on 127.0.0.1:<port>." }
  ];
}


function buildIrcManualInstructions(platform) {
  const isPs = platform === "windows-ps";
  const installScriptUrl = isPs
    ? "https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-irc/main/scripts/install.ps1"
    : "https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-irc/main/scripts/install.sh";
  switch (platform) {
    case "termux":
      return {
        installScriptUrl,
        manualInstructions: [
          "1. Open Termux (from F-Droid).",
          "2. Run: nano install.sh",
          "3. Paste this script, press Ctrl+O, Enter, then Ctrl+X to save.",
          "4. Run: sh install.sh (or: bash install.sh)",
          "5. Return to ElysiumX² (elysium://irc) and press Confirm Daemon."
        ]
      };
    case "ish":
      return {
        installScriptUrl,
        manualInstructions: [
          "1. Open iSH Shell (Alpine).",
          "2. Run: vi install.sh (no bash installation is required)",
          "3. Paste this script and save (:wq).",
          "4. Run: sh install.sh (or: bash install.sh)",
          "5. Return to ElysiumX² (elysium://irc) and press Confirm Daemon."
        ]
      };
    case "macos":
      return {
        installScriptUrl,
        manualInstructions: [
          "1. Open Terminal.",
          "2. Save this script as install.sh (nano install.sh, paste, Ctrl+O, Enter, Ctrl+X).",
          "3. Run: sh install.sh (or: bash install.sh)",
          "4. Return to ElysiumX² (elysium://irc) and press Confirm Daemon."
        ]
      };
    case "windows-ps":
      return {
        installScriptUrl,
        manualInstructions: [
          "1. Open Windows PowerShell.",
          "2. Save this script as install.ps1.",
          "3. Run: powershell -ExecutionPolicy Bypass -File .\\install.ps1",
          "4. Return to ElysiumX² (elysium://irc) and press Confirm Daemon."
        ]
      };
    default:
      return {
        installScriptUrl,
        manualInstructions: [
          "1. Open WSL2 Bash.",
          "2. Run: nano install.sh, paste this script, press Ctrl+O, Enter, Ctrl+X.",
          "3. Run: sh install.sh (or: bash install.sh)",
          "4. Return to ElysiumX² (elysium://irc) and press Confirm Daemon."
        ]
      };
  }
}

export function generateIrcWizardCompleteScript(params = {}) {
  const n = normalize(params);
  const info = PLATFORM_INFO[n.platform];
  const script = n.platform === "windows-ps" ? psScript(n) : unixScript(n);
  return {
    platform: n.platform,
    filename: "elysium-irc-" + n.platform + "-container-setup-" + n.label + info.ext,
    platformLabel: info.platformLabel,
    shellName: info.shellName,
    scriptExtension: info.ext,
    script,
    label: n.label,
    hostAddress: n.hostAddress,
    port: n.port,
    autoRecovery: n.autoRecovery,
    containerRoot:
      (n.platform === "windows-ps" ? "%USERPROFILE%\\" + IRC_CONTAINER_ROOT_DIRNAME + "\\" : "~/" + IRC_CONTAINER_ROOT_DIRNAME + "/") + n.label,
    containerLayout: ircContainerLayout(n.label, n.platform),
    preparationNotice: IRC_PREPARATION_NOTICE,
    securityWarning: IRC_CLIPBOARD_SECURITY_WARNING,
    ...buildIrcManualInstructions(n.platform)
  };
}

export function generateAllIrcWizardCompleteScripts(params = {}) {
  const out = {};
  for (const platform of IRC_WIZARD_PLATFORMS) {
    out[platform] = generateIrcWizardCompleteScript({ ...params, platform });
  }
  return out;
}
