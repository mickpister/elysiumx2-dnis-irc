import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { EMOJI_CATEGORIES, expandShortcodes, searchEmojis } from "./emoji.js";
import { RustCoreBridge, RustCoreError } from "./rust-bridge.js";
import { deriveUnifiedIrcHostId, extractLinks, parseElysiumAddress, renderMessageHtml } from "./sanitize.js";

function lp16(input) {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : Buffer.from(input);
  const len = Buffer.alloc(2);
  len.writeUInt16BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

function domainHash(tag, ...parts) {
  return crypto.createHash("sha3-256").update(Buffer.concat([lp16(tag), ...parts.map(lp16)])).digest();
}

function loadOrCreateIrcHybridSigningKeys(stateDir) {
  const keyFile = stateDir ? path.join(stateDir, "irc-hybrid-signing-keys.json") : null;
  if (keyFile && fs.existsSync(keyFile)) {
    try {
      const saved = JSON.parse(fs.readFileSync(keyFile, "utf8"));
      if (saved.ed25519PrivateKeyPem && saved.ed25519PublicKeyPem && saved.mlDsaPrivateKeyHex && saved.mlDsaPublicKeyHex) {
        return saved;
      }
    } catch {}
  }
  const ed = crypto.generateKeyPairSync("ed25519");
  const ml = crypto.generateKeyPairSync("ml-dsa-65");
  const keys = {
    ed25519PrivateKeyPem: ed.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    ed25519PublicKeyPem: ed.publicKey.export({ type: "spki", format: "pem" }).toString(),
    mlDsaPrivateKeyHex: Buffer.from(ml.privateKey.export({ type: "pkcs8", format: "der" })).toString("hex"),
    mlDsaPublicKeyHex: Buffer.from(ml.publicKey.export({ type: "spki", format: "der" })).toString("hex")
  };
  if (keyFile) {
    try {
      fs.mkdirSync(path.dirname(keyFile), { recursive: true });
      fs.writeFileSync(keyFile, JSON.stringify(keys, null, 2) + "\n", { mode: 0o600 });
    } catch {}
  }
  return keys;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");
const PKG_VERSION = (() => {
  try {
    return JSON.parse(fs.readFileSync(path.resolve(__dirname, "..", "..", "package.json"), "utf8")).version || "1.0.0";
  } catch {
    return "1.0.0";
  }
})();

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml"
};

const SECURITY_HEADERS = {
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer"
};

function enrichMessage(msg) {
  const expanded = expandShortcodes(msg.body);
  return {
    ...msg,
    body_display: expanded,
    html: renderMessageHtml(expanded),
    links: extractLinks(expanded)
  };
}

function readJsonBody(req, maxBytes = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(Object.assign(new Error("Request body too large"), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error("Invalid JSON body"), { statusCode: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  });
  res.end(body);
}

function mapErrorStatus(err) {
  if (err && typeof err.statusCode === "number") return err.statusCode;
  if (err instanceof RustCoreError) {
    switch (err.code) {
      case "SUBORDINATE_ADMIN_FORBIDDEN":
      case "UNAUTHORIZED_NOT_ROOT_ADMIN":
      case "INVALID_SIGNATURE":
      case "USER_BANNED":
      case "USER_MUTED":
      case "HOST_NICK_RESERVED":
      case "SESSION_REQUIRED":
      case "NICK_SPOOFING_FORBIDDEN":
      case "CHALLENGE_REPLAYED":
      case "CHALLENGE_EXPIRED":
      case "CHALLENGE_UNKNOWN":
        return 403;
      case "TOPIC_LOCKED":
        return 409;
      case "SNAPSHOT_INVALID":
        return 422;
      case "NO_SAVED_SNAPSHOT":
        return 404;
      case "RATE_LIMITED":
        return 429;
      case "NO_DATA_DIR":
      case "SNAPSHOT_WRITE_FAILED":
      case "RECOVERY_SETTINGS_WRITE_FAILED":
      case "SNAPSHOT_CLEAR_FAILED":
        return 500;
      case "CHANNEL_NOT_FOUND":
      case "MESSAGE_NOT_FOUND":
      case "FILE_NOT_FOUND":
        return 404;
      case "FILE_TOO_LARGE":
        return 413;
      case "SESSION_STORAGE_FULL":
      case "SESSION_FILE_LIMIT":
        return 507;
      default:
        return 400;
    }
  }
  return 500;
}


export const MAX_SHARED_FILE_BYTES = 10 * 1024 * 1024;
const LOCAL_TOKEN_HEADER = "x-local-auto-sign-token";
const LOCAL_TOKEN_FILE = ".local-auto-sign-token";

function readBinaryBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers["content-length"]);
    if (Number.isFinite(declared) && declared > maxBytes) {
      reject(Object.assign(new Error("Shared files are limited to 10 MB per file"), { statusCode: 413, code: "FILE_TOO_LARGE" }));
      req.resume();
      return;
    }
    let size = 0;
    const chunks = [];
    let rejected = false;
    req.on("data", (chunk) => {
      if (rejected) return;
      size += chunk.length;
      if (size > maxBytes) {
        rejected = true;
        reject(Object.assign(new Error("Shared files are limited to 10 MB per file"), { statusCode: 413, code: "FILE_TOO_LARGE" }));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!rejected) resolve(Buffer.concat(chunks));
    });
    req.on("error", reject);
  });
}

function decodeHeaderValue(v) {
  if (typeof v !== "string") return "";
  try {
    return decodeURIComponent(v);
  } catch {
    return v;
  }
}

export function createIrcServer(options = {}) {
  const host = options.host || "127.0.0.1";
  const port = options.port ?? 17780;
  const bridge = new RustCoreBridge({
    binPath: options.binPath,
    label: options.label || "elysium-hub",
    stateDir: options.stateDir || null,
    keysDir: options.keysDir || null
  });

  const hostSessions = new Set();
  // Per-browser chat sessions: session token -> bound nickname (lowercase key + display nick).
  const chatSessions = new Map();
  const CHAT_SESSION_TTL_MS = 24 * 60 * 60 * 1000;
  let cachedHostNick = null;

  async function hostNick() {
    if (!cachedHostNick) {
      const idData = await bridge.call("get_identity");
      cachedHostNick = idData.host_nick;
    }
    return cachedHostNick;
  }

  function chatSessionOf(req) {
    const token = req.headers["x-chat-session"];
    if (typeof token !== "string") return null;
    const s = chatSessions.get(token);
    if (!s) return null;
    if (Date.now() - s.created > CHAT_SESSION_TTL_MS) {
      chatSessions.delete(token);
      return null;
    }
    return { token, ...s };
  }

  // Resolve the acting nickname strictly from the server-side session binding.
  // A client-supplied nickname that differs from the bound one is rejected.
  async function resolveActor(req, claimedNick) {
    if (isAuthenticatedHost(req)) {
      return { nick: await hostNick(), asHost: true, session: null };
    }
    const session = chatSessionOf(req);
    if (!session) {
      throw Object.assign(new Error("Join with a nickname first: a chat session token (X-Chat-Session) is required."), {
        statusCode: 403,
        code: "SESSION_REQUIRED"
      });
    }
    if (typeof claimedNick === "string" && claimedNick.trim() && claimedNick.trim().toLowerCase() !== session.nick.toLowerCase()) {
      throw Object.assign(new Error("Nickname '" + claimedNick.trim() + "' is not bound to this chat session (spoofing blocked)."), {
        statusCode: 403,
        code: "NICK_SPOOFING_FORBIDDEN"
      });
    }
    return { nick: session.nick, asHost: false, session };
  }

  function isLoopback(req) {
    const a = req.socket.remoteAddress || "";
    return a === "127.0.0.1" || a === "::1" || a === "::ffff:127.0.0.1";
  }

  // ---- Per-boot local auto-sign token (DNS-rebinding / cross-site hardening) ----
  const localAutoSignToken = crypto.randomBytes(32).toString("hex");
  const localTokenDir = options.stateDir || path.resolve(process.cwd(), ".dnis-irc-state");
  const localTokenPath = path.join(localTokenDir, LOCAL_TOKEN_FILE);

  function writeLocalAutoSignToken() {
    fs.mkdirSync(localTokenDir, { recursive: true, mode: 0o700 });
    try { fs.unlinkSync(localTokenPath); } catch {}
    const fd = fs.openSync(localTokenPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o600);
    try {
      fs.writeSync(fd, localAutoSignToken + "\n");
    } finally {
      fs.closeSync(fd);
    }
    try { fs.chmodSync(localTokenPath, 0o600); } catch {}
  }

  function removeLocalAutoSignToken() {
    try {
      if (fs.readFileSync(localTokenPath, "utf8").trim() === localAutoSignToken) fs.unlinkSync(localTokenPath);
    } catch {}
  }

  function listeningPort() {
    const addr = server.address();
    return addr && typeof addr === "object" ? addr.port : port;
  }

  // Strict loopback Host header: exactly 127.0.0.1:<port>, localhost:<port> or [::1]:<port>.
  function hasStrictLoopbackHost(req) {
    const h = String(req.headers.host || "").trim().toLowerCase();
    const p = listeningPort();
    const allowed = ["127.0.0.1:" + p, "localhost:" + p, "[::1]:" + p];
    if (p === 80) allowed.push("127.0.0.1", "localhost", "[::1]");
    return allowed.includes(h);
  }

  // Origin must be absent (non-browser / same-origin GET) or exactly this server's loopback origin.
  function hasStrictLoopbackOrigin(req) {
    const o = req.headers.origin;
    if (o === undefined) return true;
    const v = String(o).trim().toLowerCase();
    const p = listeningPort();
    return ["http://127.0.0.1:" + p, "http://localhost:" + p, "http://[::1]:" + p].includes(v);
  }

  function isCrossSiteFetch(req) {
    const sfs = String(req.headers["sec-fetch-site"] || "").trim().toLowerCase();
    return sfs === "cross-site";
  }

  /** True only for same-machine, same-origin local requests (defeats DNS rebinding). */
  function isStrictLocalRequest(req) {
    return isLoopback(req) && hasStrictLoopbackHost(req) && hasStrictLoopbackOrigin(req) && !isCrossSiteFetch(req);
  }

  function hasValidLocalAutoSignToken(req) {
    const t = req.headers[LOCAL_TOKEN_HEADER];
    if (typeof t !== "string") return false;
    const a = Buffer.from(t.trim(), "utf8");
    const b = Buffer.from(localAutoSignToken, "utf8");
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  const sseClients = new Set();

  function broadcastEvent(type, data) {
    const payload = "event: " + type + "\ndata: " + JSON.stringify(data) + "\n\n";
    for (const client of sseClients) {
      try {
        client.write(payload);
      } catch {
        sseClients.delete(client);
      }
    }
  }

  const privateViewChallenges = new Map();
  const privateViewSessions = new Map();

  function prunePrivateViewState() {
    const now = Date.now();
    for (const [id, ch] of privateViewChallenges.entries()) {
      if (ch.expiresAt <= now) privateViewChallenges.delete(id);
    }
    for (const [tok, sess] of privateViewSessions.entries()) {
      if (sess.expiresAt <= now) privateViewSessions.delete(tok);
    }
  }

  function extractPrivateSessionToken(req) {
    const direct = req.headers["x-elysium-private-session"];
    if (typeof direct === "string" && direct.trim()) return direct.trim();
    const cookie = req.headers["cookie"];
    if (typeof cookie === "string") {
      const m = /(?:^|;\s*)elysium_private_session=([0-9a-fA-F]{64})/.exec(cookie);
      if (m && m[1]) return m[1];
    }
    return null;
  }

  function isAuthenticatedPrivateOwner(req) {
    if (isAuthenticatedHost(req)) return true;
    prunePrivateViewState();
    const tok = extractPrivateSessionToken(req);
    if (!tok) return false;
    const sess = privateViewSessions.get(tok);
    if (!sess) return false;
    if (Date.now() > sess.expiresAt) {
      privateViewSessions.delete(tok);
      return false;
    }
    return true;
  }

  function isAuthenticatedHost(req) {
    const token = req.headers["x-host-session"];
    return typeof token === "string" && hostSessions.has(token);
  }

  function isForbiddenGopherSelector(sel) {
    if (typeof sel !== "string") return true;
    if (/[\r\n\t\0]/.test(sel)) return true;
    if (/(?:^|\/)\.\.(?:\/|$)/.test(sel) || sel.includes("..")) return true;
    return false;
  }

  function formatGopherMenuLine(itemType, title, selector, canonicalHost) {
    const cleanTitle = String(title || "").replace(/[\r\n\t\0]/g, " ").slice(0, 120);
    const cleanSel = String(selector || "/").replace(/[\r\n\t\0]/g, "");
    return `${itemType}${cleanTitle}\t${cleanSel}\t${canonicalHost}.elysium\t70\r\n`;
  }

  function computePrivateViewTranscript(canonicalHost, challengeId, nonceHex) {
    const lp16 = (x) => {
      const b = typeof x === "string" ? Buffer.from(x, "utf8") : Buffer.from(x);
      const l = Buffer.alloc(2);
      l.writeUInt16BE(b.length, 0);
      return Buffer.concat([l, b]);
    };
    return crypto
      .createHash("sha3-256")
      .update(Buffer.concat([
        lp16("ElysiumX2/DNIS/IrcPrivateViewAuth/v1"),
        lp16(canonicalHost),
        lp16(challengeId),
        lp16(nonceHex)
      ]))
      .digest();
  }

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url || "/", "http://" + (req.headers.host || "127.0.0.1"));
      const pathname = parsedUrl.pathname;
      const method = req.method || "GET";

      if ((method === "GET" || method === "HEAD") && pathname === "/health") {
        const hostAddress = routerHostAddress || "";
        const ircNetworkId = hostAddress.replace(/^elysium-irc:\/\//i, "");
        const payload = JSON.stringify({
          ok: true,
          service: "dnis-irc",
          version: PKG_VERSION,
          contractVersion: 2,
          containerRole: "irc-forum",
          containerMode: "irc-forum",
          visibility: ircVisibility,
          roleVerified: ircRoleVerified,
          roleRecordDigestHex: ircRoleRecordDigestHex,
          mlDsaEnabled: true,
          gopherEnabled: true,
          gopherRelayEnabled: true,
          privateViewEnabled: ircVisibility === "private",
          ircNetworkId,
          hostAddress,
          registeredWithRouter: Boolean(routerStatus.registered)
        });
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store"
        });
        res.end(method === "HEAD" ? undefined : payload);
        return;
      }

      const canonicalHost = (routerHostAddress || "").replace(/^elysium-irc:\/\//i, "") || (label + ".dnis-irc");
      const isAuthBootstrapPath =
        pathname === "/health" ||
        pathname === "/api/host/challenge" ||
        pathname === "/api/host/auth" ||
        pathname === "/api/host/authenticate" ||
        pathname === "/api/private-view/challenge" ||
        pathname === "/api/private-view/session";

      if (ircVisibility === "private" && !isAuthBootstrapPath && !isAuthenticatedPrivateOwner(req)) {
        const wantsJson = String(req.headers.accept || "").includes("application/json") || pathname.startsWith("/api/");
        res.writeHead(403, {
          ...SECURITY_HEADERS,
          "Content-Type": wantsJson ? "application/json; charset=utf-8" : "text/html; charset=utf-8",
          "Cache-Control": "no-store"
        });
        res.end(wantsJson
          ? JSON.stringify({ ok: false, error: "Private container", scope: "target-only", canonicalAddress: canonicalHost })
          : "<!doctype html><html><body><h1>Private container</h1><p>This IRC forum is owner-only. Blocked for this node only.</p></body></html>");
        return;
      }

      // ---- Owner's Own/Private View Auth & UI (PLAN-v2) ----
      if (method === "POST" && pathname === "/api/private-view/challenge") {
        prunePrivateViewState();
        const challengeId = crypto.randomUUID();
        const nonceHex = crypto.randomBytes(32).toString("hex");
        const now = Date.now();
        const ch = { challengeId, nonceHex, nodeAddress: canonicalHost, issuedAt: now, expiresAt: now + 60_000 };
        while (privateViewChallenges.size >= 128) {
          const oldest = privateViewChallenges.keys().next().value;
          if (oldest === undefined) break;
          privateViewChallenges.delete(oldest);
        }
        privateViewChallenges.set(challengeId, ch);
        return sendJson(res, 200, { ok: true, ...ch });
      }

      if (method === "POST" && pathname === "/api/private-view/session") {
        let body;
        try {
          body = await readJsonBody(req);
        } catch {
          return sendJson(res, 400, { ok: false, error: "Invalid JSON body" });
        }
        prunePrivateViewState();
        const challengeId = String(body.challengeId || "");
        const ch = privateViewChallenges.get(challengeId);
        // Single-use: consume immediately
        if (ch) privateViewChallenges.delete(challengeId);
        if (!ch || Date.now() > ch.expiresAt) {
          return sendJson(res, 403, { ok: false, error: "Invalid or expired private-view challenge", scope: "target-only" });
        }
        const sig = body.signature || {};
        if (!sig.classicalSigBase64 || !sig.pqcSignatureHex) {
          return sendJson(res, 400, { ok: false, error: "Missing Ed25519 + ML-DSA-65 owner signature" });
        }
        const transcript = computePrivateViewTranscript(canonicalHost, ch.challengeId, ch.nonceHex);
        let edOk = false;
        let mlOk = false;
        try {
          edOk = crypto.verify(
            null,
            transcript,
            crypto.createPublicKey(ircHybridKeys.ed25519PublicKeyPem),
            Buffer.from(String(sig.classicalSigBase64), "base64")
          );
          mlOk = crypto.verify(
            null,
            transcript,
            crypto.createPublicKey({ key: Buffer.from(ircHybridKeys.mlDsaPublicKeyHex, "hex"), format: "der", type: "spki" }),
            Buffer.from(String(sig.pqcSignatureHex), "hex")
          );
        } catch {
          edOk = false;
          mlOk = false;
        }
        if (!edOk || !mlOk) {
          return sendJson(res, 403, { ok: false, error: "Owner hybrid signature (Ed25519 + ML-DSA-65) invalid", scope: "target-only" });
        }
        const sessionToken = crypto.randomBytes(32).toString("hex");
        const now = Date.now();
        while (privateViewSessions.size >= 64) {
          const oldest = privateViewSessions.keys().next().value;
          if (oldest === undefined) break;
          privateViewSessions.delete(oldest);
        }
        privateViewSessions.set(sessionToken, { sessionToken, nodeAddress: canonicalHost, issuedAt: now, expiresAt: now + 15 * 60_000 });
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "Set-Cookie": `elysium_private_session=${sessionToken}; HttpOnly; SameSite=Strict; Path=/`
        });
        res.end(JSON.stringify({ ok: true, sessionToken, nodeAddress: canonicalHost, viewerUrl: "/private" }));
        return;
      }

      if ((method === "GET" || method === "HEAD") && (pathname === "/private" || pathname === "/dnis-private" || pathname.startsWith("/dnis-private/"))) {
        if (!isAuthenticatedPrivateOwner(req)) {
          const wantsJson = String(req.headers.accept || "").includes("application/json");
          res.writeHead(403, {
            ...SECURITY_HEADERS,
            "Content-Type": wantsJson ? "application/json; charset=utf-8" : "text/html; charset=utf-8",
            "Cache-Control": "no-store"
          });
          res.end(wantsJson
            ? JSON.stringify({ ok: false, error: "Private container", scope: "target-only", canonicalAddress: canonicalHost })
            : "<!doctype html><html><body><h1>Private container</h1><p>Owner cryptographic session required.</p></body></html>");
          return;
        }
        let channels = [];
        try {
          const chData = await bridge.call("list_channels");
          channels = Array.isArray(chData.channels) ? chData.channels : [];
        } catch {}
        const safeHost = canonicalHost.replace(/[<>&"']/g, "");
        const chHtml = channels.map((c) => `<li>#${String(c.name || c).replace(/[<>&"']/g, "")}</li>`).join("") || "<li>#lobby</li>";
        const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"/><title>Owner Private View — ${safeHost}</title></head><body style="font-family:system-ui,sans-serif;background:#0b1020;color:#e5e7eb;padding:24px;"><h1>ElysiumX² IRC Owner Private View</h1><p>Node: <code>${safeHost}</code> · Visibility: <strong>${ircVisibility}</strong> · Gopher Relay: <strong>enabled</strong></p><h2>Active Channels</h2><ul>${chHtml}</ul></body></html>`;
        res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
        res.end(method === "HEAD" ? undefined : html);
        return;
      }

      // ---- Gopher Server & Relay (PLAN-v2: every node is a Gopher server + relay) ----
      if ((method === "GET" || method === "HEAD") && (pathname === "/gopher" || pathname.startsWith("/gopher/"))) {
        const rawSelector = pathname === "/gopher" ? "/" : pathname.slice("/gopher".length) || "/";
        let decodedSelector = rawSelector;
        try { decodedSelector = decodeURIComponent(rawSelector); } catch {}
        if (isForbiddenGopherSelector(rawSelector) || isForbiddenGopherSelector(decodedSelector)) {
          return sendJson(res, 403, { ok: false, error: "Forbidden gopher selector", scope: "target-only" });
        }
        if (decodedSelector === "/about") {
          const bodyText = `ElysiumX2 DNIS IRC Gopher Node\nAddress: elysium-irc://${canonicalHost}.elysium\nRole: irc-forum\nVisibility: ${ircVisibility}\n`;
          res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
          res.end(method === "HEAD" ? undefined : bodyText);
          return;
        }
        if (decodedSelector === "/search") {
          const q = (parsedUrl.searchParams.get("q") || decodeURIComponent(parsedUrl.search.replace(/^\?/, "")) || "").trim();
          let channels = [];
          try {
            const chData = await bridge.call("list_channels");
            channels = Array.isArray(chData.channels) ? chData.channels : [];
          } catch {}
          let menu = "";
          for (const ch of channels) {
            const name = String(ch.name || ch);
            if (!q || name.toLowerCase().includes(q.toLowerCase())) {
              menu += formatGopherMenuLine("0", `Channel #${name}`, `/channel/${name}`, canonicalHost);
            }
          }
          menu += ".\r\n";
          res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
          res.end(method === "HEAD" ? undefined : menu);
          return;
        }
        if (decodedSelector.startsWith("/channel/")) {
          const chName = decodedSelector.slice("/channel/".length).replace(/[^a-zA-Z0-9_-]/g, "");
          let lines = `ElysiumX2 IRC Channel #${chName} on ${canonicalHost}.elysium\n`;
          try {
            const found = await bridge.call("search_messages", { query: "", channel: chName });
            const msgs = Array.isArray(found.messages) ? found.messages.slice(-50) : [];
            for (const m of msgs) {
              lines += `[${m.nick || "anon"}] ${String(m.text || "").replace(/[\r\n]/g, " ")}\n`;
            }
          } catch {}
          res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
          res.end(method === "HEAD" ? undefined : lines);
          return;
        }
        // Default root RFC 1436 Gopher menu (zero IP leakage)
        let channels = [];
        try {
          const chData = await bridge.call("list_channels");
          channels = Array.isArray(chData.channels) ? chData.channels : [];
        } catch {}
        let menu = formatGopherMenuLine("i", `ElysiumX2 DNIS IRC Gopher (${canonicalHost}.elysium)`, "fake", canonicalHost);
        menu += formatGopherMenuLine("0", "About this IRC Gopher node", "/about", canonicalHost);
        menu += formatGopherMenuLine("7", "Search IRC channels & Gopher relay", "/search", canonicalHost);
        for (const ch of channels) {
          const name = String(ch.name || ch);
          menu += formatGopherMenuLine("0", `Channel #${name}`, `/channel/${name}`, canonicalHost);
        }
        menu += ".\r\n";
        res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
        res.end(method === "HEAD" ? undefined : menu);
        return;
      }

      if (method === "GET" && pathname === "/api/gopher-search") {
        const q = (parsedUrl.searchParams.get("q") || "").trim();
        const allowLocal = ircVisibility !== "private" || isAuthenticatedPrivateOwner(req);
        const results = [];
        if (allowLocal) {
          let channels = [];
          try {
            const chData = await bridge.call("list_channels");
            channels = Array.isArray(chData.channels) ? chData.channels : [];
          } catch {}
          for (const ch of channels) {
            const name = String(ch.name || ch);
            if (!q || name.toLowerCase().includes(q.toLowerCase())) {
              results.push({
                itemType: "0",
                displayTitle: `Channel #${name}`,
                selector: `/channel/${name}`,
                nodeAddress: canonicalHost,
                gopherUrl: `gopher://${canonicalHost}.elysium/0/channel/${name}`,
                source: "local",
                verified: true
              });
            }
          }
        }
        const peerResults = [];
        if (routerUrl) {
          try {
            const ac = new AbortController();
            const t = setTimeout(() => ac.abort(), 2500);
            const r = await fetch(`${routerUrl.replace(/\/+$/, "")}/api/gopher-search?q=${encodeURIComponent(q)}`, { signal: ac.signal });
            clearTimeout(t);
            if (r.ok) {
              const data = await r.json();
              if (Array.isArray(data.results)) {
                for (const item of data.results) {
                  if (item && item.nodeAddress !== canonicalHost) results.push(item);
                }
              }
              peerResults.push({ nodeAddress: routerUrl, ok: true, count: Array.isArray(data.results) ? data.results.length : 0 });
            } else {
              peerResults.push({ nodeAddress: routerUrl, ok: false, error: `HTTP ${r.status}` });
            }
          } catch (err) {
            peerResults.push({ nodeAddress: routerUrl, ok: false, error: err instanceof Error ? err.message : String(err) });
          }
        }
        const gopherMenu = results.map((r) => formatGopherMenuLine(r.itemType || "0", r.displayTitle, r.selector, r.nodeAddress || canonicalHost)).join("") + ".\r\n";
        return sendJson(res, 200, { ok: true, query: q, totalResults: results.length, results, peerResults, gopherMenu });
      }

      if (method === "GET" && pathname === "/api/events") {
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
          Connection: "keep-alive"
        });
        res.write("event: connected\ndata: {}\n\n");
        sseClients.add(res);
        req.on("close", () => sseClients.delete(res));
        return;
      }

      if (method === "GET" && pathname === "/api/dnis-service") {
        const addr = server.address();
        const actualPort = addr && typeof addr === "object" ? addr.port : port;
        const d = await bridge.call("get_dnis_service", { port: actualPort });
        return sendJson(res, 200, d);
      }

      if (method === "GET" && pathname === "/api/dnis-router-status") {
        // On-demand re-register (e.g. right after the DNIS router was started).
        if (parsedUrl.searchParams.get("reregister") === "1") await registerWithDnisRouter();
        return sendJson(res, 200, { ok: true, ...routerStatus });
      }

      if (method === "GET" && pathname === "/api/moderation-lists") {
        if (!isAuthenticatedHost(req)) {
          return sendJson(res, 403, {
            ok: false,
            code: "UNAUTHORIZED_NOT_ROOT_ADMIN",
            message: "Only the sole root-certificate host admin may view ban/mute lists."
          });
        }
        const d = await bridge.call("list_moderation_lists");
        return sendJson(res, 200, d);
      }

      if (method === "GET" && pathname === "/api/identity") {
        const data = await bridge.call("get_identity");
        return sendJson(res, 200, {
          ...data,
          host_authenticated: isAuthenticatedHost(req)
        });
      }

      if (method === "GET" && pathname === "/api/emojis") {
        const q = parsedUrl.searchParams.get("q");
        if (q) {
          return sendJson(res, 200, { results: searchEmojis(q, 32) });
        }
        return sendJson(res, 200, { categories: EMOJI_CATEGORIES });
      }

      if (method === "GET" && pathname === "/api/channels") {
        const data = await bridge.call("list_channels");
        return sendJson(res, 200, data);
      }

      const chMatch = pathname.match(/^\/api\/channels\/([^/]+)\/messages$/);
      if (method === "GET" && chMatch) {
        const channelName = decodeURIComponent(chMatch[1]);
        const data = await bridge.call("get_channel_state", { channel: channelName });
        const enriched = (data.channel?.messages || []).map(enrichMessage);
        return sendJson(res, 200, {
          channel: { ...data.channel, messages: enriched },
          users: data.users
        });
      }

      if (method === "GET" && pathname === "/api/search") {
        const q = parsedUrl.searchParams.get("q") || "";
        const channel = parsedUrl.searchParams.get("channel") || undefined;
        const data = await bridge.call("search_messages", { query: q, channel });
        return sendJson(res, 200, {
          messages: (data.messages || []).map(enrichMessage)
        });
      }

      if (method === "POST" && pathname === "/api/join") {
        const body = await readJsonBody(req);
        const asHost = isAuthenticatedHost(req);
        const previous = chatSessionOf(req);
        const requestedNick = asHost ? await hostNick() : String(body.nick || "");
        const data = await bridge.call("join_user", {
          nick: requestedNick,
          as_verified_host: asHost
        });
        // Re-joining on the same browser session releases the previous nickname binding.
        if (previous && previous.nick.toLowerCase() !== data.user.nick.toLowerCase() && !previous.asHost) {
          try { await bridge.call("part_user", { nick: previous.nick }); } catch {}
        }
        const token = previous ? previous.token : crypto.randomBytes(32).toString("hex");
        chatSessions.set(token, { nick: data.user.nick, asHost, created: Date.now() });
        const fresh = await bridge.call("list_channels");
        broadcastEvent("presence", { users: fresh.users });
        return sendJson(res, 200, { ...data, users: fresh.users, session_token: token, nick: data.user.nick });
      }

      if (method === "POST" && pathname === "/api/part") {
        const body = await readJsonBody(req);
        const actor = await resolveActor(req, body.nick);
        const data = await bridge.call("part_user", { nick: actor.nick });
        if (actor.session) chatSessions.delete(actor.session.token);
        broadcastEvent("presence", { users: data.users });
        return sendJson(res, 200, { ...data, parted: actor.nick });
      }

      if (method === "POST" && pathname === "/api/messages") {
        const body = await readJsonBody(req);
        const actor = await resolveActor(req, body.sender);
        const asHost = actor.asHost;
        const expandedBody = expandShortcodes(body.body || "");
        const data = await bridge.call("send_message", {
          channel: body.channel || "#general",
          sender: actor.nick,
          body: expandedBody,
          as_verified_host: asHost
        });
        const enriched = enrichMessage(data.message);
        broadcastEvent("message", { message: enriched, garlic_frame: data.garlic_frame });
        return sendJson(res, 201, { message: enriched, garlic_frame: data.garlic_frame });
      }

      if (method === "POST" && pathname === "/api/reactions") {
        const body = await readJsonBody(req);
        const actor = await resolveActor(req, body.nick);
        const data = await bridge.call("toggle_reaction", {
          channel: body.channel || "#general",
          message_id: body.message_id || "",
          nick: actor.nick,
          emoji: body.emoji || ""
        });
        const enriched = enrichMessage(data.message);
        broadcastEvent("reaction", { message: enriched });
        return sendJson(res, 200, { message: enriched });
      }

      // ---- Session-scoped volatile file sharing (max 10 MB per file) ----
      if (pathname === "/api/files" || pathname.startsWith("/api/files/")) {
        // Shared files are visible to joined chat participants of this live IRC session.
        let actor = null;
        if (isAuthenticatedHost(req)) {
          actor = { nick: await hostNick(), asHost: true };
        } else {
          const session = chatSessionOf(req);
          if (session) actor = { nick: session.nick, asHost: session.asHost };
        }
        if (!actor) {
          return sendJson(res, 403, {
            ok: false,
            code: "SESSION_REQUIRED",
            message: "Join the chat first: shared session files require a chat session (X-Chat-Session)."
          });
        }

        if (method === "POST" && pathname === "/api/files") {
          const data = await readBinaryBody(req, MAX_SHARED_FILE_BYTES);
          if (data.length === 0) {
            return sendJson(res, 400, { ok: false, code: "EMPTY_FILE", message: "Cannot share an empty file." });
          }
          const filename = decodeHeaderValue(req.headers["x-file-name"]) || parsedUrl.searchParams.get("filename") || "shared-file";
          const channel = decodeHeaderValue(req.headers["x-channel"]) || parsedUrl.searchParams.get("channel") || "#general";
          const mime = String(req.headers["content-type"] || "application/octet-stream");
          const result = await bridge.call("share_file", {
            channel,
            sender: actor.nick,
            filename,
            mime_type: mime,
            data_base64: data.toString("base64"),
            as_verified_host: actor.asHost
          });
          const enriched = enrichMessage(result.message);
          broadcastEvent("message", { message: enriched, garlic_frame: result.garlic_frame });
          broadcastEvent("file_share", { file: result.file, message: enriched });
          return sendJson(res, 201, { ok: true, file: result.file, message: enriched });
        }

        if (method === "GET" && pathname === "/api/files") {
          const channel = parsedUrl.searchParams.get("channel") || undefined;
          const list = await bridge.call("list_files", channel ? { channel } : {});
          return sendJson(res, 200, { ok: true, ...list });
        }

        const fileMatch = pathname.match(/^\/api\/files\/([A-Fa-f0-9]{24})$/);
        if (method === "GET" && fileMatch) {
          const got = await bridge.call("get_file", { id: fileMatch[1] });
          const bytes = Buffer.from(got.data_base64, "base64");
          const sha = crypto.createHash("sha256").update(bytes).digest("hex");
          if (sha !== String(got.file.sha256).toLowerCase()) {
            return sendJson(res, 500, { ok: false, code: "FILE_INTEGRITY_FAILED", message: "Shared file failed its SHA-256 integrity check." });
          }
          res.writeHead(200, {
            ...SECURITY_HEADERS,
            "Content-Type": "application/octet-stream",
            "Content-Length": bytes.length,
            "Content-Disposition": got.content_disposition,
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Cache-Control": "no-store",
            "X-File-Sha256": sha,
            "X-File-Mime-Type": String(got.file.mime_type).replace(/[^A-Za-z0-9!#$&^_.+\-/]/g, "")
          });
          res.end(bytes);
          return;
        }

        return sendJson(res, 405, { ok: false, code: "METHOD_NOT_ALLOWED", message: "Method not allowed" });
      }

      // Root-certificate host authentication: server-issued single-use nonce + Ed25519 signature.
      if (method === "GET" && pathname === "/api/host/challenge") {
        const ch = await bridge.call("issue_host_challenge");
        return sendJson(res, 200, {
          ok: true,
          ...ch,
          local_root_key_signing_available: isStrictLocalRequest(req)
        });
      }

      // Per-boot local auto-sign token: served ONLY to same-origin local UI requests
      // that pass the strict loopback Host / Origin / Sec-Fetch-Site checks.
      if (method === "GET" && pathname === "/api/host/local-auto-sign-token") {
        if (!isStrictLocalRequest(req)) {
          return sendJson(res, 403, {
            ok: false,
            code: "LOCAL_ONLY_FORBIDDEN",
            message: "The local auto-sign token is only served to same-origin requests from this device's loopback IRC UI."
          });
        }
        return sendJson(res, 200, { ok: true, local_auto_sign_token: localAutoSignToken, header: "X-Local-Auto-Sign-Token" });
      }

      if (method === "POST" && pathname === "/api/host/auth") {
        const body = await readJsonBody(req);
        if (typeof body.secret !== "undefined") {
          return sendJson(res, 403, {
            ok: false,
            code: "UNAUTHORIZED_NOT_ROOT_ADMIN",
            message: "Plaintext host unlock tokens are no longer accepted. Use root-certificate challenge-response: GET /api/host/challenge, sign it with the root private key, then POST the challenge and signature."
          });
        }
        if (typeof body.challenge !== "string" || !body.challenge.trim()) {
          return sendJson(res, 400, {
            ok: false,
            code: "INVALID_PARAMS",
            message: "challenge (from GET /api/host/challenge) is required"
          });
        }

        let signatureHex = typeof body.signature_hex === "string" ? body.signature_hex.trim() : "";
        let method_used = "root_cert_signature";
        if (!signatureHex && body.use_local_root_key === true) {
          // Optional local-only unlock helper: the daemon signs the issued challenge with the
          // container root key, only for loopback callers. Nothing secret is ever logged.
          if (!isStrictLocalRequest(req)) {
            return sendJson(res, 403, {
              ok: false,
              code: "UNAUTHORIZED_NOT_ROOT_ADMIN",
              message: "Local root-key signing is only available to same-origin loopback clients (strict Host/Origin/Sec-Fetch-Site check failed)."
            });
          }
          if (!hasValidLocalAutoSignToken(req)) {
            return sendJson(res, 403, {
              ok: false,
              code: "LOCAL_AUTO_SIGN_TOKEN_REQUIRED",
              message: "Local root-key signing requires the per-boot X-Local-Auto-Sign-Token header issued to the local UI."
            });
          }
          try {
            const signed = await bridge.call("sign_host_challenge", { challenge: body.challenge });
            signatureHex = signed.signature_hex;
            method_used = "local_root_key_challenge_response";
          } catch (e) {
            return sendJson(res, 403, {
              ok: false,
              code: e instanceof RustCoreError ? e.code : "UNAUTHORIZED_NOT_ROOT_ADMIN",
              message: e?.message || "Root-certificate host authentication failed."
            });
          }
        }
        if (!signatureHex) {
          return sendJson(res, 400, { ok: false, code: "INVALID_PARAMS", message: "signature_hex is required" });
        }

        try {
          await bridge.call("verify_host_challenge", { challenge: body.challenge, signature_hex: signatureHex });
        } catch (e) {
          return sendJson(res, 403, {
            ok: false,
            code: e instanceof RustCoreError ? e.code : "UNAUTHORIZED_NOT_ROOT_ADMIN",
            message: "Root-certificate host authentication failed: " + (e?.message || "")
          });
        }

        const sessionToken = crypto.randomBytes(32).toString("hex");
        hostSessions.add(sessionToken);
        const idData = await bridge.call("get_identity");
        return sendJson(res, 200, {
          ok: true,
          host_session: sessionToken,
          host_nick: idData.host_nick,
          certificate: idData.certificate,
          auth_method: method_used
        });
      }

      if (method === "POST" && pathname === "/api/host/moderate") {
        const body = await readJsonBody(req);
        if (!isAuthenticatedHost(req)) {
          const action = String(body.action || "").toLowerCase();
          if (["op", "addadmin", "promote", "grant", "setadmin", "delegate", "subadmin"].includes(action)) {
            await bridge.call("attempt_admin_delegation", { action });
          }
          return sendJson(res, 403, {
            ok: false,
            code: "UNAUTHORIZED_NOT_ROOT_ADMIN",
            message: "Only the sole root-certificate host admin may execute moderation actions."
          });
        }

        const result = await bridge.call("sign_and_moderate_as_host", {
          action: body.action || "",
          channel: body.channel || null,
          target: body.target || null,
          message_id: body.message_id || null,
          topic: body.topic || null,
          reason: body.reason || null
        });
        const channelsData = await bridge.call("list_channels");
        broadcastEvent("moderation", {
          result,
          channels: channelsData.channels,
          users: channelsData.users
        });
        return sendJson(res, 200, { ok: true, result, ...channelsData });
      }

      // ---- Host Admin: Chat History & Recovery (sole root-certificate host only) ----
      if (pathname.startsWith("/api/admin/") && ["/api/admin/recovery", "/api/admin/auto-recovery", "/api/admin/save-snapshot", "/api/admin/clear-snapshot", "/api/admin/export-chat", "/api/admin/restore-snapshot"].includes(pathname)) {
        if (!isAuthenticatedHost(req)) {
          return sendJson(res, 403, {
            ok: false,
            code: "UNAUTHORIZED_NOT_ROOT_ADMIN",
            message: "Only the sole root-certificate host admin may view, save, export, or change chat history recovery."
          });
        }

        if (method === "GET" && pathname === "/api/admin/recovery") {
          const status = await bridge.call("get_recovery_status");
          return sendJson(res, 200, { ok: true, status });
        }

        if (method === "POST" && pathname === "/api/admin/auto-recovery") {
          const body = await readJsonBody(req);
          if (typeof body.enabled !== "boolean") {
            return sendJson(res, 400, { ok: false, code: "INVALID_PARAMS", message: "enabled (boolean) is required" });
          }
          const status = await bridge.call("set_auto_recovery", { enabled: body.enabled });
          broadcastEvent("recovery", { status });
          return sendJson(res, 200, { ok: true, status });
        }

        if (method === "POST" && pathname === "/api/admin/save-snapshot") {
          const status = await bridge.call("save_snapshot");
          return sendJson(res, 200, { ok: true, status });
        }

        if (method === "POST" && pathname === "/api/admin/restore-snapshot") {
          const status = await bridge.call("restore_snapshot");
          const channelsData = await bridge.call("list_channels");
          broadcastEvent("recovery", { status, restored: true });
          broadcastEvent("moderation", { channels: channelsData.channels, users: channelsData.users });
          return sendJson(res, 200, { ok: true, status });
        }

        if (method === "POST" && pathname === "/api/admin/clear-snapshot") {
          const result = await bridge.call("clear_snapshot");
          return sendJson(res, 200, { ok: true, ...result });
        }

        if (method === "GET" && pathname === "/api/admin/export-chat") {
          const format = parsedUrl.searchParams.get("format") || "json";
          const exported = await bridge.call("export_chat", { format });
          const download = parsedUrl.searchParams.get("download") !== "0";
          res.writeHead(200, {
            ...SECURITY_HEADERS,
            "Content-Type": exported.content_type,
            "Cache-Control": "no-store",
            ...(download
              ? { "Content-Disposition": 'attachment; filename="' + String(exported.filename).replace(/[^A-Za-z0-9._-]/g, "_") + '"' }
              : {})
          });
          res.end(exported.content);
          return;
        }

        return sendJson(res, 405, { ok: false, code: "METHOD_NOT_ALLOWED", message: "Method not allowed" });
      }

      if (
        method === "POST" &&
        ["/api/admin/add", "/api/op", "/api/promote", "/api/grant"].includes(pathname)
      ) {
        const action = pathname.split("/").pop();
        await bridge.call("attempt_admin_delegation", { action });
        return sendJson(res, 403, { ok: false, code: "SUBORDINATE_ADMIN_FORBIDDEN" });
      }

      if (method === "GET") {
        const relPath = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
        const resolved = path.resolve(PUBLIC_DIR, relPath);
        if (!resolved.startsWith(PUBLIC_DIR + path.sep) && resolved !== PUBLIC_DIR) {
          return sendJson(res, 403, { error: "Forbidden" });
        }
        if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
          const ext = path.extname(resolved).toLowerCase();
          const mime = MIME_TYPES[ext] || "application/octet-stream";
          res.writeHead(200, {
            ...SECURITY_HEADERS,
            "Content-Type": mime
          });
          fs.createReadStream(resolved).pipe(res);
          return;
        }
      }

      return sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      const status = mapErrorStatus(err);
      return sendJson(res, status, {
        ok: false,
        code: err instanceof RustCoreError ? err.code : (err && typeof err.code === "string" ? err.code : "SERVER_ERROR"),
        message: err?.message || "Internal server error"
      });
    }
  });

  // ---- DNIS router auto-registration (service slot "irc") ----
  // Registers this isolated IRC container with the local DNIS protocol router on
  // 127.0.0.1:17777. Non-fatal when the router is not running yet: retried
  // periodically and re-registered on demand so a router started later picks it up.
  const routerUrl = String(
    options.routerUrl ?? process.env.DNIS_ROUTER_URL ?? "http://127.0.0.1:17777"
  ).replace(/\/+$/, "");
  const routerRegistrationEnabled =
    options.registerWithRouter ?? (process.env.DNIS_IRC_REGISTER_ROUTER !== "0" && routerUrl !== "");
  const routerRetryMs = Number(options.routerRetryMs ?? process.env.DNIS_IRC_ROUTER_RETRY_MS ?? 15000);
  let routerTimer = null;
  let routerHostAddress = null;
  const ircVisibility = (options.visibility ?? process.env.DNIS_CONTAINER_VISIBILITY ?? "public") === "private" ? "private" : "public";
  const ircHybridKeys = loadOrCreateIrcHybridSigningKeys(options.stateDir);
  let ircRoleVerified = true;
  let ircRoleRecordDigestHex = "";
  if (options.stateDir) {
    try {
      const roleFile = path.join(options.stateDir, "container-role.json");
      if (fs.existsSync(roleFile)) {
        const rec = JSON.parse(fs.readFileSync(roleFile, "utf8"));
        if (rec && typeof rec.recordDigestHex === "string") ircRoleRecordDigestHex = rec.recordDigestHex;
      }
    } catch {
      ircRoleVerified = false;
    }
  }
  const routerStatus = { enabled: routerRegistrationEnabled, router: routerUrl, registered: false, attempts: 0, last_error: null, last_registered_at_ms: null, signatureVerified: false };

  async function registerWithDnisRouter() {
    if (!routerRegistrationEnabled) return routerStatus;
    routerStatus.attempts += 1;
    try {
      const endpoint = "http://127.0.0.1:" + listeningPort();
      const parsedHost = routerHostAddress ? parseElysiumAddress(routerHostAddress) : null;
      const canonicalHost = parsedHost && parsedHost.kind === "node" ? parsedHost.canonicalAddress : String(routerHostAddress || "").replace(/^elysium-irc:\/\//i, "");
      const ts = Date.now();
      const transcript = domainHash("ElysiumX2/DNIS/IrcRouterRegister/v1", "irc", endpoint, canonicalHost, String(ts));
      const edPriv = crypto.createPrivateKey(ircHybridKeys.ed25519PrivateKeyPem);
      const mlPriv = crypto.createPrivateKey({ key: Buffer.from(ircHybridKeys.mlDsaPrivateKeyHex, "hex"), format: "der", type: "pkcs8" });
      const classicalSigBase64 = crypto.sign(null, transcript, edPriv).toString("base64");
      const pqcSignatureHex = crypto.sign(null, transcript, mlPriv).toString("hex");
      const res = await fetch(routerUrl + "/api/register-service", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          service: "irc",
          endpoint,
          hostAddress: routerHostAddress,
          protocol: "elysium-irc",
          ircRootClassicalPublicKeyPem: ircHybridKeys.ed25519PublicKeyPem,
          ircRootPqcPublicKeyHex: ircHybridKeys.mlDsaPublicKeyHex,
          timestamp: ts,
          signature: { classicalSigBase64, pqcSignatureHex }
        }),
        signal: AbortSignal.timeout(3000)
      });
      const data = await res.json().catch(() => ({}));
      routerStatus.registered = res.ok && data.ok !== false;
      routerStatus.last_error = routerStatus.registered ? null : "router responded " + res.status;
      if (routerStatus.registered) routerStatus.last_registered_at_ms = Date.now();
    } catch (e) {
      routerStatus.registered = false;
      routerStatus.last_error = e?.cause?.code || e?.name || e?.message || "unreachable";
    }
    return routerStatus;
  }

  function startRouterRegistration(hostAddress) {
    routerHostAddress = hostAddress;
    if (!routerRegistrationEnabled) return;
    registerWithDnisRouter().catch(() => {});
    routerTimer = setInterval(() => {
      registerWithDnisRouter().catch(() => {});
    }, Math.max(1000, routerRetryMs));
    routerTimer.unref?.();
  }

  function stopRouterRegistration() {
    if (routerTimer) clearInterval(routerTimer);
    routerTimer = null;
  }

  let actualUrl = "http://" + host + ":" + port;

  return {
    server,
    bridge,
    routerStatus,
    registerWithDnisRouter,
    localTokenPath,
    get url() {
      return actualUrl;
    },
    async start() {
      bridge.start();
      const ident = await bridge.call("get_identity");
      routerHostAddress = ident?.certificate?.address || null;
      writeLocalAutoSignToken();
      await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, host, () => {
          server.removeListener("error", reject);
          const addr = server.address();
          if (addr && typeof addr === "object") {
            actualUrl = "http://" + addr.address + ":" + addr.port;
          }
          resolve();
        });
      });
      startRouterRegistration(routerHostAddress);
      return actualUrl;
    },
    async stop() {
      stopRouterRegistration();
      removeLocalAutoSignToken();
      for (const client of sseClients) {
        try { client.end(); } catch {}
      }
      sseClients.clear();
      await new Promise((resolve) => server.close(() => resolve()));
      await bridge.close();
    }
  };
}
