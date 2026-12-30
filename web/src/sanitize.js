import crypto from "node:crypto";

const ALLOWED_SCHEMES = new Set([
  "https:",
  "http:",
  "elysium:",
  "dnis:",
  "elysium-irc:",
  "gopher:"
]);

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]{14}$/;
const BASE58_CHARS_RE = /^[1-9A-HJ-NP-Za-km-z]+$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const INTERNAL_PAGE_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const EXPLICIT_DNIS_SCHEMES = new Set(["elysium", "dnis", "elysium-irc"]);
const KNOWN_SCHEMES = new Set(["elysium", "dnis", "elysium-irc", "https", "gopher"]);

// Matches explicit schemes including dangerous ones so we can inspect and reject them safely
const URL_TOKEN_RE = /((?:https?|elysium|dnis|elysium-irc|gopher|javascript|data|vbscript|file|blob):\/\/[^\s<>"'\x60]+|(?:javascript|data|vbscript):[^\s<>"'\x60]+)/gi;

export function base58Encode(bytes) {
  const buf = Buffer.from(bytes);
  if (buf.length === 0) return "";
  let zeros = 0;
  while (zeros < buf.length && buf[zeros] === 0) zeros++;
  let value = BigInt("0x" + buf.toString("hex"));
  let encoded = "";
  while (value > 0n) {
    const rem = Number(value % 58n);
    value /= 58n;
    encoded = BASE58_ALPHABET[rem] + encoded;
  }
  return "1".repeat(zeros) + encoded;
}

/**
 * Unified IRC host-ID derivation (CONTRACT-v2 §3.1):
 * base58(SHA3-256("elysium-irc-address-v1:" || pubkeyBytes || ":" || lowercaseLabel)).slice(0, 14)
 */
export function deriveUnifiedIrcHostId(pubkeyBytes, label) {
  const cleanLabel = String(label || "elysium-hub").trim().toLowerCase();
  const payload = Buffer.concat([
    Buffer.from("elysium-irc-address-v1:", "utf8"),
    Buffer.from(pubkeyBytes),
    Buffer.from(":" + cleanLabel, "utf8")
  ]);
  const digest = crypto.createHash("sha3-256").update(payload).digest();
  return base58Encode(digest).slice(0, 14);
}

function splitAuthorityAndSuffix(rest) {
  let fragment = "";
  let query = "";
  let working = rest;
  const hashIdx = working.indexOf("#");
  if (hashIdx >= 0) {
    fragment = working.slice(hashIdx);
    working = working.slice(0, hashIdx);
  }
  const qIdx = working.indexOf("?");
  if (qIdx >= 0) {
    query = working.slice(qIdx);
    working = working.slice(0, qIdx);
  }
  const slashIdx = working.indexOf("/");
  if (slashIdx >= 0) {
    return { authority: working.slice(0, slashIdx), path: working.slice(slashIdx) || "/", query, fragment };
  }
  return { authority: working, path: "/", query, fragment };
}

function splitHostPort(authority) {
  if (!authority) return { host: "", port: null };
  if (/[\s@\[\]\\]/.test(authority)) return null;
  const colonIdx = authority.lastIndexOf(":");
  if (colonIdx === -1) return { host: authority, port: null };
  const host = authority.slice(0, colonIdx);
  const portStr = authority.slice(colonIdx + 1);
  if (!/^\d{1,5}$/.test(portStr)) return null;
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

/** Canonical ElysiumX² Address Parser (CONTRACT-v2 §3). */
export function parseElysiumAddress(rawInput) {
  const trimmed = String(rawInput ?? "").trim();
  if (!trimmed) return { kind: "passthrough", raw: trimmed };

  let scheme = null;
  let rest = trimmed;
  const schemeSlashes = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/(.*)$/s.exec(trimmed);
  if (schemeSlashes) {
    const rawScheme = schemeSlashes[1].toLowerCase();
    if (!KNOWN_SCHEMES.has(rawScheme)) return { kind: "passthrough", raw: trimmed };
    scheme = rawScheme;
    rest = schemeSlashes[2];
  } else {
    const compact = /^([A-Za-z][A-Za-z0-9+.-]*):(.*)$/s.exec(trimmed);
    if (compact) {
      const rawScheme = compact[1].toLowerCase();
      if (EXPLICIT_DNIS_SCHEMES.has(rawScheme)) {
        scheme = rawScheme;
        rest = compact[2];
      } else if (/^\d+$/.test((compact[2].split(/[/?#]/)[0] || ""))) {
        scheme = null;
        rest = trimmed;
      } else {
        return { kind: "passthrough", raw: trimmed };
      }
    }
  }

  const isExplicitDnis = scheme !== null && EXPLICIT_DNIS_SCHEMES.has(scheme);
  if (/[\u0000-\u001f\u007f]/.test(rest)) {
    return isExplicitDnis ? { kind: "blocked", reason: "invalid-host", scheme, raw: trimmed } : { kind: "passthrough", raw: trimmed };
  }

  const { authority, path, query, fragment } = splitAuthorityAndSuffix(rest);
  if (!authority) {
    return isExplicitDnis ? { kind: "blocked", reason: "empty-host", scheme, raw: trimmed } : { kind: "passthrough", raw: trimmed };
  }
  const hostPort = splitHostPort(authority);
  if (!hostPort) {
    return isExplicitDnis ? { kind: "blocked", reason: "invalid-port", scheme, raw: trimmed } : { kind: "passthrough", raw: trimmed };
  }

  let rawHost = hostPort.host;
  if (rawHost.endsWith(".")) rawHost = rawHost.slice(0, -1);
  if (!rawHost) {
    return isExplicitDnis ? { kind: "blocked", reason: "empty-host", scheme, raw: trimmed } : { kind: "passthrough", raw: trimmed };
  }

  if (scheme === "elysium" && !rawHost.includes(".")) {
    const page = rawHost.toLowerCase();
    if (INTERNAL_PAGE_RE.test(page) && hostPort.port === null) {
      return { kind: "internal-page", scheme: "elysium", page, path, query, fragment };
    }
    return { kind: "blocked", reason: "invalid-host", scheme: "elysium", raw: trimmed };
  }

  const parts = rawHost.split(".");
  if (parts.length < 2 || parts.length > 3) {
    return isExplicitDnis ? { kind: "blocked", reason: "invalid-host", scheme, raw: trimmed } : { kind: "passthrough", raw: trimmed };
  }
  if (parts.length === 3 && parts[2].toLowerCase() !== "elysium") {
    return isExplicitDnis ? { kind: "blocked", reason: "invalid-tld", scheme, raw: trimmed } : { kind: "passthrough", raw: trimmed };
  }

  const rawLabel = parts[0];
  const rawNodeId = parts[1]; // NEVER lowercased!
  const label = rawLabel.toLowerCase();

  if (/^\d+$/.test(rawLabel) && /^\d+$/.test(rawNodeId)) {
    return isExplicitDnis ? { kind: "blocked", reason: "invalid-host", scheme, raw: trimmed } : { kind: "passthrough", raw: trimmed };
  }
  if (!LABEL_RE.test(label)) {
    return isExplicitDnis ? { kind: "blocked", reason: "invalid-label", scheme, raw: trimmed } : { kind: "passthrough", raw: trimmed };
  }
  if (rawNodeId.length !== 14) {
    if (isExplicitDnis) {
      const looksLikeTld = parts.length === 2 && /^[a-z]{2,4}$/.test(rawNodeId);
      return { kind: "blocked", reason: looksLikeTld ? "invalid-host" : "invalid-node-id-length", scheme, raw: trimmed };
    }
    return { kind: "passthrough", raw: trimmed };
  }
  if (!BASE58_CHARS_RE.test(rawNodeId)) {
    return isExplicitDnis ? { kind: "blocked", reason: "invalid-base58-char", scheme, raw: trimmed } : { kind: "passthrough", raw: trimmed };
  }

  const canonicalAddress = label + "." + rawNodeId;
  const plane = scheme === "elysium-irc" ? "irc" : scheme === "gopher" ? "gopher" : "auto";
  const displayScheme = plane === "irc" ? "elysium-irc" : "elysium";
  return {
    kind: "node",
    scheme,
    label,
    nodeId: rawNodeId,
    canonicalAddress,
    displayAddress: displayScheme + "://" + canonicalAddress + ".elysium",
    plane,
    port: hostPort.port,
    path,
    query,
    fragment
  };
}

export function escapeHtml(input) {
  return String(input ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function stripTrailingPunctuation(raw) {
  let url = raw;
  let trailing = "";
  while (url.length > 0 && /[.,!?;:)\]}]/.test(url[url.length - 1])) {
    if (url[url.length - 1] === ")") {
      const opens = (url.match(/\(/g) || []).length;
      const closes = (url.match(/\)/g) || []).length;
      if (closes <= opens) break;
    }
    trailing = url[url.length - 1] + trailing;
    url = url.slice(0, -1);
  }
  return { url, trailing };
}

export function isValidDnisAuthority(authority) {
  const cleaned = String(authority || "").trim().replace(/\.$/, "");
  const origParts = cleaned.split(".");
  if (origParts.length !== 2 && !(origParts.length === 3 && origParts[2].toLowerCase() === "elysium")) {
    return false;
  }
  const label = origParts[0].toLowerCase();
  const id = origParts[1];
  return LABEL_RE.test(label) && BASE58_RE.test(id);
}

export function sanitizeUrl(rawUrl) {
  if (typeof rawUrl !== "string") {
    return { safe: false, reason: "URL must be a string" };
  }
  const cleaned = rawUrl.replace(/[\u0000-\u001F\u007F]/g, "").trim();
  if (!cleaned) {
    return { safe: false, reason: "Empty URL" };
  }
  const schemeMatch = cleaned.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)/);
  if (!schemeMatch) {
    return { safe: false, reason: "Missing URL scheme" };
  }
  const scheme = schemeMatch[1].toLowerCase();
  if (!ALLOWED_SCHEMES.has(scheme)) {
    return { safe: false, reason: "Blocked disallowed URL scheme: " + scheme };
  }
  if (scheme === "elysium:" || scheme === "dnis:" || scheme === "elysium-irc:") {
    const parsed = parseElysiumAddress(cleaned);
    if (parsed.kind !== "node") {
      return { safe: false, reason: "Invalid DNIS address authority (" + (parsed.reason || parsed.kind) + "): " + cleaned };
    }
    const suffix = (parsed.path === "/" && !cleaned.includes("/", scheme.length + 2) ? "" : parsed.path) + parsed.query + parsed.fragment;
    const normalized = scheme + "//" + parsed.canonicalAddress + suffix;
    return {
      safe: true,
      href: normalized,
      scheme: scheme.slice(0, -1),
      host: parsed.canonicalAddress,
      pathname: parsed.path + parsed.query,
      display: normalized
    };
  }
  try {
    const parsed = new URL(cleaned);
    if (!ALLOWED_SCHEMES.has(parsed.protocol.toLowerCase())) {
      return { safe: false, reason: "Blocked protocol: " + parsed.protocol };
    }
    if (!parsed.hostname) {
      return { safe: false, reason: "Missing hostname" };
    }
    return {
      safe: true,
      href: parsed.href,
      scheme: parsed.protocol.toLowerCase().slice(0, -1),
      host: parsed.host,
      pathname: parsed.pathname + parsed.search,
      display: cleaned
    };
  } catch {
    return { safe: false, reason: "Malformed URL" };
  }
}

export function extractLinks(text) {
  const input = String(text ?? "");
  const links = [];
  const seen = new Set();
  URL_TOKEN_RE.lastIndex = 0;
  let match;
  while ((match = URL_TOKEN_RE.exec(input)) !== null) {
    const { url } = stripTrailingPunctuation(match[0]);
    const check = sanitizeUrl(url);
    if (check.safe && !seen.has(check.href)) {
      seen.add(check.href);
      links.push({
        href: check.href,
        scheme: check.scheme,
        host: check.host,
        pathname: check.pathname,
        display: check.display
      });
    }
  }
  return links;
}

export function renderMessageHtml(text, options = {}) {
  const input = typeof options.transform === "function"
    ? options.transform(String(text ?? ""))
    : String(text ?? "");
  URL_TOKEN_RE.lastIndex = 0;
  let out = "";
  let lastIndex = 0;
  let match;
  while ((match = URL_TOKEN_RE.exec(input)) !== null) {
    const start = match.index;
    if (start > lastIndex) {
      out += escapeHtml(input.slice(lastIndex, start));
    }
    const { url, trailing } = stripTrailingPunctuation(match[0]);
    const check = sanitizeUrl(url);
    if (check.safe) {
      const safeHref = escapeHtml(check.href);
      const safeLabel = escapeHtml(check.display);
      const cls = "irc-link irc-link-" + check.scheme.replace(/[^a-z0-9-]/g, "");
      out += '<a href="' + safeHref + '" target="_blank" rel="noopener noreferrer" class="' + cls + '">' + safeLabel + "</a>";
    } else {
      out += escapeHtml(url);
    }
    if (trailing) out += escapeHtml(trailing);
    lastIndex = start + match[0].length;
  }
  if (lastIndex < input.length) {
    out += escapeHtml(input.slice(lastIndex));
  }
  return out;
}
