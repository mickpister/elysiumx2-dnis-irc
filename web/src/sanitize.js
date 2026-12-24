const ALLOWED_SCHEMES = new Set([
  "https:",
  "http:",
  "dnis:",
  "elysium-irc:",
  "gopher:"
]);

const BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]{10,44}$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;

// Matches explicit schemes including dangerous ones so we can inspect and reject them safely
const URL_TOKEN_RE = /((?:https?|dnis|elysium-irc|gopher|javascript|data|vbscript|file|blob):\/\/[^\s<>"'\x60]+|(?:javascript|data|vbscript):[^\s<>"'\x60]+)/gi;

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
  const origParts = String(authority || "").trim().split(".");
  if (origParts.length !== 2) return false;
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
  if (scheme === "dnis:" || scheme === "elysium-irc:") {
    const rest = cleaned.slice(scheme.length);
    if (!rest.startsWith("//")) {
      return { safe: false, reason: "DNIS URL must start with //" };
    }
    const afterSlashes = rest.slice(2);
    const slashIdx = afterSlashes.indexOf("/");
    const authority = slashIdx === -1 ? afterSlashes : afterSlashes.slice(0, slashIdx);
    const pathname = slashIdx === -1 ? "/" : afterSlashes.slice(slashIdx);
    if (!isValidDnisAuthority(authority)) {
      return { safe: false, reason: "Invalid DNIS address authority: " + authority };
    }
    const normalized = scheme + "//" + authority + (pathname === "/" && slashIdx === -1 ? "" : pathname);
    return {
      safe: true,
      href: normalized,
      scheme: scheme.slice(0, -1),
      host: authority,
      pathname,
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
    if (trailing) {
      out += escapeHtml(trailing);
    }
    lastIndex = start + match[0].length;
  }
  if (lastIndex < input.length) {
    out += escapeHtml(input.slice(lastIndex));
  }
  return out;
}
