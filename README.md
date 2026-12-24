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

---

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
- **Export Chat** downloads the full archive as JSON, TXT, or Markdown: `GET /api/admin/export-chat?format=json|txt|md` (host session required).

## IRC Wizard Complete Script (isolated IRC container)

`web/src/wizard-script.js` exports `generateIrcWizardCompleteScript({ platform, label, hostAddress, port, rootCertPem, rootPrivateKeyPem, autoRecovery })` for `termux`, `ish`, `macos`, `windows-ps`, and `windows-wsl`. Each script is a setup daemon for an isolated IRC container earmarked exclusively for IRC chats at `~/.elysiumx2-dnis-irc-container/<label>/`: it installs dependencies, imports this repository into the container root, isolates the root certificate/private key and optional `chat-snapshot.json` in the container sandbox, builds `dnis-irc-core`, and starts the prepackaged IRC service on `127.0.0.1:17780`.

## License

MIT License — see [LICENSE](./LICENSE).
