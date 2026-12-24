import assert from "node:assert/strict";
import test from "node:test";
import { ALL_EMOJIS, EMOJI_CATEGORIES, expandShortcodes, searchEmojis } from "../src/emoji.js";
import { extractLinks, renderMessageHtml, sanitizeUrl } from "../src/sanitize.js";

test("hyperlink sanitization allows https, http, dnis, elysium-irc, and gopher", () => {
  const validUrls = [
    "https://github.com/mickpister/elysiumx2-dnis-irc",
    "http://example.com/path?a=1",
    "dnis://portal.5HueCGU8rMjxEX",
    "elysium-irc://citadel.9WzDXwBbmkg8ZT",
    "gopher://gopher.floodgap.com/1/world"
  ];
  for (const url of validUrls) {
    const res = sanitizeUrl(url);
    assert.equal(res.safe, true, "Expected safe URL: " + url);
  }
});

test("hyperlink sanitization blocks javascript, data, vbscript, file, and invalid dnis URLs", () => {
  const badUrls = [
    "javascript:alert(1)",
    "JaVaScRiPt:alert(document.cookie)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "file:///etc/passwd",
    "blob:https://example.com/123",
    "dnis://bad-no-id",
    "elysium-irc://label.0OIl_invalid_base58"
  ];
  for (const url of badUrls) {
    const res = sanitizeUrl(url);
    assert.equal(res.safe, false, "Expected blocked URL: " + url);
  }
});

test("renderMessageHtml escapes XSS payloads and auto-links safe schemes with noopener noreferrer", () => {
  const raw = 'Hello <script>alert(1)</script> visit https://example.com & dnis://portal.5HueCGU8rMjxEX not javascript:alert(2)';
  const html = renderMessageHtml(raw);
  assert.ok(!html.includes("<script>"), "Raw <script> tag must be escaped");
  assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  assert.ok(html.includes('href="https://example.com/"'));
  assert.ok(html.includes('href="dnis://portal.5HueCGU8rMjxEX"'));
  assert.ok(html.includes('rel="noopener noreferrer"'));
  assert.ok(!html.includes('href="javascript:'), "javascript: must never be turned into a link");

  const links = extractLinks(raw);
  assert.equal(links.length, 2);
  assert.equal(links[0].scheme, "https");
  assert.equal(links[1].scheme, "dnis");
});

test("emoji catalog has 6 categories, 200+ emojis, shortcode expansion, and search", () => {
  assert.equal(EMOJI_CATEGORIES.length, 6);
  assert.ok(ALL_EMOJIS.length >= 200, "Expected at least 200 emojis, got " + ALL_EMOJIS.length);

  const expanded = expandShortcodes("Launch :rocket: with :lock: and :fire: :bird: :unknown_xyz:");
  assert.equal(expanded, "Launch 🚀 with 🔒 and 🔥 🐦 :unknown_xyz:");

  const hits = searchEmojis("rock");
  assert.ok(hits.some((e) => e.shortcode === "rocket" && e.char === "🚀"));
});
