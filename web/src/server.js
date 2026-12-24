import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { EMOJI_CATEGORIES, expandShortcodes, searchEmojis } from "./emoji.js";
import { RustCoreBridge, RustCoreError } from "./rust-bridge.js";
import { extractLinks, renderMessageHtml } from "./sanitize.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");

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
        return 403;
      case "RATE_LIMITED":
        return 429;
      case "NO_DATA_DIR":
      case "SNAPSHOT_WRITE_FAILED":
      case "RECOVERY_SETTINGS_WRITE_FAILED":
      case "SNAPSHOT_CLEAR_FAILED":
        return 500;
      case "CHANNEL_NOT_FOUND":
      case "MESSAGE_NOT_FOUND":
        return 404;
      default:
        return 400;
    }
  }
  return 500;
}

export function createIrcServer(options = {}) {
  const host = options.host || "127.0.0.1";
  const port = options.port ?? 17780;
  const bridge = new RustCoreBridge({
    binPath: options.binPath,
    label: options.label || "elysium-hub",
    stateDir: options.stateDir || null
  });

  const hostAuthSecret = options.hostAuthSecret || crypto.randomBytes(24).toString("hex");
  const hostSessions = new Set();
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

  function isAuthenticatedHost(req) {
    const token = req.headers["x-host-session"];
    return typeof token === "string" && hostSessions.has(token);
  }

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url || "/", "http://" + (req.headers.host || "127.0.0.1"));
      const pathname = parsedUrl.pathname;
      const method = req.method || "GET";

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
        const data = await bridge.call("join_user", {
          nick: body.nick || "",
          as_verified_host: asHost
        });
        broadcastEvent("presence", { users: data.users });
        return sendJson(res, 200, data);
      }

      if (method === "POST" && pathname === "/api/part") {
        const body = await readJsonBody(req);
        const data = await bridge.call("part_user", { nick: body.nick || "" });
        broadcastEvent("presence", { users: data.users });
        return sendJson(res, 200, data);
      }

      if (method === "POST" && pathname === "/api/messages") {
        const body = await readJsonBody(req);
        const asHost = isAuthenticatedHost(req);
        const expandedBody = expandShortcodes(body.body || "");
        const data = await bridge.call("send_message", {
          channel: body.channel || "#general",
          sender: body.sender || "",
          body: expandedBody,
          as_verified_host: asHost
        });
        const enriched = enrichMessage(data.message);
        broadcastEvent("message", { message: enriched, garlic_frame: data.garlic_frame });
        return sendJson(res, 201, { message: enriched, garlic_frame: data.garlic_frame });
      }

      if (method === "POST" && pathname === "/api/reactions") {
        const body = await readJsonBody(req);
        const data = await bridge.call("toggle_reaction", {
          channel: body.channel || "#general",
          message_id: body.message_id || "",
          nick: body.nick || "",
          emoji: body.emoji || ""
        });
        const enriched = enrichMessage(data.message);
        broadcastEvent("reaction", { message: enriched });
        return sendJson(res, 200, { message: enriched });
      }

      if (method === "POST" && pathname === "/api/host/auth") {
        const body = await readJsonBody(req);
        let verified = false;

        if (typeof body.secret === "string" && body.secret.length === hostAuthSecret.length) {
          const a = Buffer.from(body.secret, "utf8");
          const b = Buffer.from(hostAuthSecret, "utf8");
          if (crypto.timingSafeEqual(a, b)) {
            const challenge = crypto.randomBytes(16).toString("hex");
            const signed = await bridge.call("sign_host_challenge", { challenge });
            const check = await bridge.call("verify_host_challenge", {
              challenge,
              signature_hex: signed.signature_hex
            });
            verified = Boolean(check.verified);
          }
        } else if (typeof body.challenge === "string" && typeof body.signature_hex === "string") {
          const check = await bridge.call("verify_host_challenge", {
            challenge: body.challenge,
            signature_hex: body.signature_hex
          });
          verified = Boolean(check.verified);
        }

        if (!verified) {
          return sendJson(res, 403, {
            ok: false,
            code: "UNAUTHORIZED_NOT_ROOT_ADMIN",
            message: "Root-certificate host authentication failed."
          });
        }

        const sessionToken = crypto.randomBytes(32).toString("hex");
        hostSessions.add(sessionToken);
        const idData = await bridge.call("get_identity");
        return sendJson(res, 200, {
          ok: true,
          host_session: sessionToken,
          host_nick: idData.host_nick,
          certificate: idData.certificate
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
      if (pathname.startsWith("/api/admin/") && ["/api/admin/recovery", "/api/admin/auto-recovery", "/api/admin/save-snapshot", "/api/admin/clear-snapshot", "/api/admin/export-chat"].includes(pathname)) {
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
        code: err instanceof RustCoreError ? err.code : "SERVER_ERROR",
        message: err?.message || "Internal server error"
      });
    }
  });

  let actualUrl = "http://" + host + ":" + port;

  return {
    server,
    bridge,
    hostAuthSecret,
    get url() {
      return actualUrl;
    },
    async start() {
      bridge.start();
      await bridge.call("get_identity");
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
      return actualUrl;
    },
    async stop() {
      for (const client of sseClients) {
        try { client.end(); } catch {}
      }
      sseClients.clear();
      await new Promise((resolve) => server.close(() => resolve()));
      await bridge.close();
    }
  };
}
