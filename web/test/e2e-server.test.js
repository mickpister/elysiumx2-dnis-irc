import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createIrcServer } from "../src/server.js";


async function localToken(baseUrl) {
  const r = await fetch(baseUrl + "/api/host/local-auto-sign-token");
  return (await r.json()).local_auto_sign_token;
}

test("live Rust core + Node.js end-to-end messaging, hyperlinks, emojis, reactions, and sole-admin enforcement", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dnis-irc-e2e-"));
  const instance = createIrcServer({
    host: "127.0.0.1",
    port: 0,
    label: "sovereign",
    stateDir: tmpDir
  });

  const baseUrl = await instance.start();
  try {
    // 1. Identity & security headers
    const idRes = await fetch(baseUrl + "/api/identity");
    assert.equal(idRes.status, 200);
    assert.equal(idRes.headers.get("x-content-type-options"), "nosniff");
    assert.equal(idRes.headers.get("x-frame-options"), "DENY");
    assert.ok(idRes.headers.get("content-security-policy").includes("object-src 'none'"));

    const idData = await idRes.json();
    assert.ok(idData.certificate.address.startsWith("elysium-irc://sovereign."));
    assert.equal(idData.certificate.cert_fingerprint_sha3_256.length, 64);

    // 2. Join user & send message with hyperlinks + emoji shortcodes + XSS payload
    const joinRes = await fetch(baseUrl + "/api/join", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ nick: "alice" })
    });
    assert.equal(joinRes.status, 200);
    const aliceSession = (await joinRes.json()).session_token;
    assert.ok(aliceSession && aliceSession.length === 64);
    const aliceHeaders = { "Content-Type": "application/json", "X-Chat-Session": aliceSession };

    const msgRes = await fetch(baseUrl + "/api/messages", {
      method: "POST",
      headers: aliceHeaders,
      body: JSON.stringify({
        channel: "#general",
        sender: "alice",
        body: "Check https://example.org & elysium-irc://citadel.9WzDXwBbmkg8ZT :rocket: :fire: <img src=x onerror=alert(1)>"
      })
    });
    assert.equal(msgRes.status, 201);
    const msgData = await msgRes.json();
    assert.ok(msgData.message.body_display.includes("🚀"));
    assert.ok(msgData.message.body_display.includes("🔥"));
    assert.ok(!msgData.message.html.includes("<img"));
    assert.equal(msgData.message.links.length, 2);
    assert.ok(msgData.garlic_frame.frame_id.length === 24);

    // 3. Emoji reactions & search
    const reactRes = await fetch(baseUrl + "/api/reactions", {
      method: "POST",
      headers: aliceHeaders,
      body: JSON.stringify({
        channel: "#general",
        message_id: msgData.message.id,
        nick: "alice",
        emoji: "🔥"
      })
    });
    assert.equal(reactRes.status, 200);
    const reactData = await reactRes.json();
    assert.deepEqual(reactData.message.reactions["🔥"], ["alice"]);

    const searchRes = await fetch(baseUrl + "/api/search?q=citadel");
    const searchData = await searchRes.json();
    assert.equal(searchData.messages.length, 1);

    // 4. Unauthenticated moderation is rejected
    const unauthMod = await fetch(baseUrl + "/api/host/moderate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "kick", target: "alice" })
    });
    assert.equal(unauthMod.status, 403);
    assert.equal((await unauthMod.json()).code, "UNAUTHORIZED_NOT_ROOT_ADMIN");

    // 5. Legacy plaintext unlock tokens are rejected
    const badAuth = await fetch(baseUrl + "/api/host/auth", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret: "wrong-secret" })
    });
    assert.equal(badAuth.status, 403);

    // 6. Root-certificate challenge-response: server nonce + local root-key signature (loopback helper)
    const chRes = await fetch(baseUrl + "/api/host/challenge");
    assert.equal(chRes.status, 200);
    const chData = await chRes.json();
    assert.equal(chData.ttl_ms, 60000);
    const goodAuth = await fetch(baseUrl + "/api/host/auth", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Local-Auto-Sign-Token": await localToken(baseUrl) },
      body: JSON.stringify({ challenge: chData.challenge, use_local_root_key: true })
    });
    assert.equal(goodAuth.status, 200);
    const authData = await goodAuth.json();
    assert.ok(authData.host_session);

    // 7. Authenticated Host Root Admin CAN create channels, mute, delete messages
    const createCh = await fetch(baseUrl + "/api/host/moderate", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Host-Session": authData.host_session
      },
      body: JSON.stringify({ action: "channel_create", channel: "#pqc", topic: "Post-quantum chat" })
    });
    assert.equal(createCh.status, 200);
    const createData = await createCh.json();
    assert.ok(createData.channels.some((c) => c.name === "#pqc"));

    // 8. EVEN the authenticated Host Root Admin CANNOT add subordinate admins or OP anyone!
    for (const forbiddenAction of ["op", "addadmin", "promote", "grant", "delegate"]) {
      const forbidRes = await fetch(baseUrl + "/api/host/moderate", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Host-Session": authData.host_session
        },
        body: JSON.stringify({ action: forbiddenAction, target: "alice" })
      });
      assert.equal(forbidRes.status, 403);
      const forbidData = await forbidRes.json();
      assert.equal(forbidData.code, "SUBORDINATE_ADMIN_FORBIDDEN");
    }

    // 9. Explicit /api/admin/add, /api/op, and chat slash commands are rejected with SUBORDINATE_ADMIN_FORBIDDEN
    for (const endpoint of ["/api/admin/add", "/api/op", "/api/promote"]) {
      const r = await fetch(baseUrl + endpoint, { method: "POST" });
      assert.equal(r.status, 403);
      assert.equal((await r.json()).code, "SUBORDINATE_ADMIN_FORBIDDEN");
    }

    const slashRes = await fetch(baseUrl + "/api/messages", {
      method: "POST",
      headers: aliceHeaders,
      body: JSON.stringify({ channel: "#general", sender: "alice", body: "/op alice" })
    });
    assert.equal(slashRes.status, 403);
    assert.equal((await slashRes.json()).code, "SUBORDINATE_ADMIN_FORBIDDEN");
  } finally {
    await instance.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
