# ElysiumX² DNIS IRC Chat (`elysiumx2-dnis-irc`)

**ElysiumX² DNIS IRC** is an open-source, sovereign **decentralized IRC chat**, **Distributed Network Identity System (DNIS)**, **memory-safe Rust messaging engine**, **secure Node.js web client**, **Ed25519 root-certificate authentication**, **SHA3-256 identity binding**, **sole-admin zero-trust moderation**, **social-engineering resistant chat**, **garlic-framed gossip transport**, **padded traffic-analysis-resistant framing**, **IP-free sovereign self-hosting**, **clickable hyperlink sharing**, **XSS-safe URL sanitization**, **full Unicode emoji picker**, **emoji reactions and shortcodes**, **multi-channel real-time SSE chat**, **flood-protected IRC server**, and **elysium-irc:// protocol** implementation built for the ElysiumX² ecosystem.

---

## Core Security Invariant: Sole Root-Certificate Host Admin Only

Whoever hosts an IRC server from their `elysium-irc://<label>.<base58id>` public address and Ed25519 root certificate/private key is **automatically the one and only administrator**.

- **Zero Subordinate Admins:** There is **no** command, HTTP route, RPC method, role table, or protocol message to add subordinate admins or delegate equal privileges.
- **Protocol-Level Rejection:** Any attempt to run `OP`, `DEOP`, `ADDADMIN`, `PROMOTE`, `GRANT`, `SETADMIN`, `SUBADMIN`, `DELEGATE`, `MOD`, `HALFOP`, `SUPEROP`, `/op`, `/addadmin`, `/promote`, or `/grant` is **cryptographically and architecturally rejected** with `SUBORDINATE_ADMIN_FORBIDDEN` — even if signed by the host's own key — eliminating social-engineering admin takeover attacks.
- **Fresh Ed25519 Signatures on Every Moderation Action:** Every moderation action (`kick`, `ban`, `unban`, `mute`, `unmute`, `topic_lock`, `topic_unlock`, `set_topic`, `channel_create`, `channel_delete`, `message_delete`) must carry a fresh Ed25519 signature, unique replay-protected nonce, and fresh timestamp (±60s) verified strictly against the single immutable `host_admin_pubkey`.

---

## Hybrid Architecture (Rust Core + Secure Node.js)

```text
┌──────────────────────────────────────────────────────────────────────┐
│  Browser UI (web/public/)                                            │
│  • Clickable hyperlinks (https, http, dnis, elysium-irc, gopher)     │
│  • Full Unicode Emoji Picker (6 categories, 200+ emojis, :shortcodes)│
│  • Per-message reactions, live SSE feed, search, dark/light theme    │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ HTTP + SSE (127.0.0.1:17780, strict CSP)
┌───────────────────────────────▼──────────────────────────────────────┐
│  Secure Node.js Bridge & Web Server (web/src/) — Zero npm bloat      │
│  • XSS-safe URL sanitizer (blocks javascript:, data:, vbscript:)     │
│  • Safe link preview cards + rel="noopener noreferrer"               │
│  • Host Root-Cert Ed25519 challenge-response authentication          │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ NDJSON-RPC over stdin/stdout IPC
┌───────────────────────────────▼──────────────────────────────────────┐
│  Memory-Safe Rust Core (rust-core/) — dnis-irc-core                  │
│  • Ed25519 + SHA3-256 Root Certificate (elysium-irc://<label>.<id>)  │
│  • Single immutable host_admin_pubkey (subordinate admins forbidden) │
│  • Garlic/Gossip padded frames (1/4/16 KiB) + SHA3-256 integrity     │
│  • Per-sender sliding-window flood/rate limiter + state persistence  │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Quick Start

### Prerequisites
- **Rust** (1.85+ / stable toolchain)
- **Node.js** 24+

### Build, Test, and Run

```bash
# 1. Build the optimized Rust core binary
npm run build:rust

# 2. Run both Rust and Node.js test suites
npm run test:all

# 3. Launch your sovereign DNIS IRC server on 127.0.0.1:17780
npm start
```

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Local bind address |
| `PORT` | `17780` | Local HTTP/SSE port |
| `DNIS_IRC_LABEL` | `elysium-hub` | Label for your `elysium-irc://<label>.<base58id>` address |
| `DNIS_IRC_STATE_DIR` | `./.dnis-irc-state` | Container data directory for the root identity, signed `chat-recovery.json`, and the signed `chat-snapshot.json` |
| `DNIS_IRC_AUTO_RECOVERY` | `0` | Set `1` to enable Auto-Recovery on first start (only if the host admin has not saved a recovery preference yet) |
| `DNIS_IRC_CORE_BIN` | auto-detected | Optional explicit path to compiled `dnis-irc-core` binary |
| `DNIS_IRC_KEYS_DIR` | `<state-dir>/../keys` when the container layout exists | Wizard root-key directory (`host_root_private_key.pem`, `host_root_cert.pem`); also `--keys-dir` |

---

## Root-Key Handoff, Host Authentication, Sessions & DNIS Service Descriptor

- **Unified root key:** the core loads the wizard's `keys/host_root_private_key.pem` (PKCS#8 Ed25519). If `keys/host_root_cert.pem` (SPKI or X.509) carries a different public key, or `data/host_root_identity.json` holds a different key, the core refuses to start (fail closed). With no PEM key, a fresh identity is generated and its public SPKI cert is exported to `keys/host_root_cert.pem`. `container.json` supplies `label`, `port`, and `autoRecovery` defaults (env/CLI override), and a `hostAddress` that differs from the canonical `elysium-irc://<label>.<id>` aborts startup.
- **Host authentication:** `GET /api/host/challenge` issues a single-use nonce (60 s TTL). `POST /api/host/auth` requires that nonce plus an Ed25519 signature over `ELYSIUM-IRC-HOST-CHALLENGE|v1|<nonce>` by the root key. Replayed, expired, or client-chosen nonces are rejected. Plaintext unlock tokens no longer exist and nothing secret is logged. On loopback only, the UI may ask the daemon to sign the issued challenge with the local container root key (`use_local_root_key: true`). The signing helper refuses any challenge the core did not issue. To defeat DNS rebinding and cross-site requests, `use_local_root_key: true` additionally requires a strict loopback `Host` (`127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>`), an absent or loopback `Origin`, no `Sec-Fetch-Site: cross-site`, and the per-boot `X-Local-Auto-Sign-Token` header. That random 32-byte token is written owner-only (`0600`) to `data/.local-auto-sign-token` on every start, removed on shutdown, and served by `GET /api/host/local-auto-sign-token` only to same-origin local UI requests that pass the same strict checks (anything else gets `403`).
- **Session-bound nicknames:** `/api/join` returns `session_token`; messages, reactions, and `/api/part` use the `X-Chat-Session` header and the nickname bound to that session. A differing client-supplied nickname is rejected (`NICK_SPOOFING_FORBIDDEN`).
- **Moderation:** banned and muted users cannot react; a locked topic cannot be changed until it is unlocked (`TOPIC_LOCKED`).
- **DNIS sub-protocol descriptor:** `GET /api/dnis-service` returns the irc / elysium-irc service descriptor with hostAddress, rootPublicKeyHex, port, status online, containerLabel, and soleAdminEnforced true, for the unified DNIS protocol router.

## Immersive Client Features

- **Clickable Hyperlink Sharing:** Automatically links `https://`, `http://`, `dnis://`, `elysium-irc://`, and `gopher://` with `target="_blank" rel="noopener noreferrer"` and renders structured safe link preview cards. Dangerous schemes (`javascript:`, `data:`, `vbscript:`, `file:`, `blob:`) are strictly neutralized.
- **Full Emoji Support:** 6 categorized Unicode tabs (**Smileys & People**, **Gestures & Hands**, **Nature & Animals**, **Tech & Security**, **Symbols & Badges**, **Flags & World**) with 200+ emojis, live `:shortcode:` autocomplete (`:fire:`, `:rocket:`, `:lock:`, `:bird:`, etc.), and per-message emoji reactions.
- **Keyboard Shortcuts:** `Enter` to send, `Shift+Enter` for newline, `Ctrl/Cmd+K` to search messages, `Ctrl/Cmd+E` to toggle the emoji picker, and `Esc` to close popovers.
- **Host-Only Controls:** Moderation controls (create/delete channels, lock/set topic, delete messages, mute, kick, ban) are hidden from regular users and cryptographically gated behind the host's root certificate.

---

## Host Admin: Chat History & Recovery

Only the sole root-certificate host admin (after **Host Root Unlock**) sees **Chat History & Recovery**:

- **Volatile by default (Auto-Recovery OFF):** chat history lives in memory only; a restart or intermittent drop clears unsaved history.
- **Auto-Recovery (Container Snapshot) ON:** the Rust core atomically writes a root-key-signed `chat-snapshot.json` (channels, messages, speakers, timestamps, hyperlinks, reactions) into the container data dir on every change and verifies + reloads it on startup. A tampered snapshot is rejected fail-closed and never loaded.
- **Manual Save Snapshot** writes a signed snapshot on demand; **Clear Disk Snapshot** wipes it.
- With Auto-Recovery OFF, a valid saved snapshot is **not** auto-loaded on restart, but `/api/admin/recovery` reports `savedSnapshotAvailable: true` and the host sees **Restore Saved Snapshot** (`POST /api/admin/restore-snapshot`). Turning Auto-Recovery ON while live chat is empty restores the saved snapshot instead of overwriting it.
- **Export Chat** downloads the full archive as JSON, TXT, or Markdown: `GET /api/admin/export-chat?format=json|txt|md` (host session required).

## Session File Sharing (up to 10 MB, volatile)

- `POST /api/files` (raw body, `X-Chat-Session` or host session, `X-File-Name`, `X-Channel`, `Content-Type`) stores a shared file strictly in the Rust core's volatile RAM, scoped to the live IRC session (fresh `live_session_id` on every start). Hard limit 10 MB per file (`413` above), 100 MB total per live session (`507` when full). Filenames and MIME types are sanitized and a SHA-256 hash is recorded. A file-share card message is posted to the channel and broadcast over SSE (`message` + `file_share`).
- `GET /api/files[?channel=]` lists shared files; `GET /api/files/<id>` downloads as `Content-Disposition: attachment` with `X-Content-Type-Options: nosniff` and `application/octet-stream`, re-checking SHA-256. Both require a joined chat session.
- The web UI has a 📎 share button and renders clickable download cards next to emojis and hyperlinks.
- Volatility: if the session/daemon ends without the sole root-certificate host saving, all shared files are permanently lost. **Manual Save Snapshot**, **Auto-Recovery**, and **Export (JSON includes file bytes + SHA-256; TXT/MD list files)** preserve them inside the root-key-signed container snapshot; **Restore Saved Snapshot** brings back chat history, structure, and the saved files (each file's SHA-256 is verified fail-closed).

## IRC Wizard Complete Script (isolated IRC container)

`web/src/wizard-script.js` exports `generateIrcWizardCompleteScript({ platform, label, hostAddress, port, rootCertPem, rootPrivateKeyPem, autoRecovery })` for `termux`, `ish`, `macos`, `windows-ps`, and `windows-wsl`. Each script is a setup daemon for an isolated IRC container earmarked exclusively for IRC chats at `~/.elysiumx2-dnis-irc-container/<label>/`: it installs dependencies, imports this repository into the container root, isolates the root certificate/private key and optional `chat-snapshot.json` in the container sandbox, builds `dnis-irc-core`, and starts the prepackaged IRC service on `127.0.0.1:17780`. Each IRC container also gets its **own isolated BusyBox-backed environment** at `busybox-root/` (BusyBox binary + applet links and an IRC-specific environment file carrying its Network Integration ID `elysium-irc://<label>.<hostId>`), completely separate from the Linux/web DNIS container `~/.elysiumx2-dnis/<label>`. On macOS without BusyBox, the launcher falls back to a native `sandbox-exec` profile that only allows writes inside the IRC container; on native Windows PowerShell without `busybox.exe` the isolated directory sandbox is used (native fallback noted; WSL2 gives BusyBox isolation). On startup the Node server registers with the local DNIS router via `POST http://127.0.0.1:17777/api/register-service` with `{ service: "irc", endpoint: "http://127.0.0.1:<port>", hostAddress, protocol: "elysium-irc" }`, retries periodically if the router is not running yet, and re-registers on demand via `GET /api/dnis-router-status?reregister=1` (`DNIS_ROUTER_URL` overrides the router URL, `DNIS_IRC_REGISTER_ROUTER=0` disables).

## License

MIT License — see [LICENSE](./LICENSE).


## Automated & Fallback Installation (`scripts/install.sh` / `scripts/install.ps1`)

Run the idempotent installer on **Termux (Android)**, **iSH (iOS Alpine)**, **Linux (Debian/Ubuntu/Fedora/Arch)**, or **macOS**:

```bash
curl -fsSL https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-irc/main/scripts/install.sh -o install.sh
sh install.sh --label elysium-hub
```

On **Windows (PowerShell or WSL2)**:

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-irc/main/scripts/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Label elysium-hub
```

The installer builds the Rust core, creates an isolated BusyBox root in `~/.elysiumx2-dnis-irc-container/<label>/busybox-root` (completely separate from the DNIS web container), registers platform auto-start hooks, starts the IRC daemon on `127.0.0.1:17780`, auto-registers with the DNIS router on `127.0.0.1:17777`, and waits for `GET http://127.0.0.1:17780/health` to return `200 OK`.

## Unified Container v2, ML-DSA-65 Router Registration & Persistence

- **Unified Container Root**: `scripts/install.sh` and `scripts/install.ps1` use `~/.elysiumx2-dnis/<label>/` and perform copy-based migration from legacy `~/.elysiumx2-dnis-irc-container/<label>/busybox-root` without deleting legacy data.
- **Public / Private IRC Forum (`--visibility public|private`)**: Private forums return HTTP 403 `Private container` (per-target fail-closed) to unauthenticated callers while remaining accessible to the authenticated root host.
- **Signed Hybrid Router Registration**: `POST /api/register-service` to the local DNIS router is signed with both Ed25519 and FIPS 204 ML-DSA-65 (`mlDsaEnabled: true` in `/health` v2).
- **Persistence & Reinstall Cleanup**: Existing signed roles are auto-detected (`This container is cryptographically already assigned: ...`); deleted containers carrying a signed `container-tombstone.json` are automatically cleaned on reinstall.
