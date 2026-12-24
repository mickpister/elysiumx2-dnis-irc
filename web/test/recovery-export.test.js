import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createIrcServer } from "../src/server.js";

async function hostLogin(baseUrl) {
  const ch = await (await fetch(baseUrl + "/api/host/challenge")).json();
  const r = await fetch(baseUrl + "/api/host/auth", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Local-Auto-Sign-Token": await localToken(baseUrl) },
    body: JSON.stringify({ challenge: ch.challenge, use_local_root_key: true })
  });
  assert.equal(r.status, 200);
  return (await r.json()).host_session;
}


async function localToken(baseUrl) {
  const r = await fetch(baseUrl + "/api/host/local-auto-sign-token");
  return (await r.json()).local_auto_sign_token;
}

test("host-only Chat History & Recovery: export json/txt/md, Auto-Recovery toggle, snapshot reload, non-admin rejection", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dnis-irc-recovery-"));
  let aliceHeaders = null;
  let instance = createIrcServer({ host: "127.0.0.1", port: 0, label: "recover", stateDir: tmpDir });
  let baseUrl = await instance.start();
  const snapshotPath = path.join(tmpDir, "chat-snapshot.json");
  try {
    const jr = await fetch(baseUrl + "/api/join", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ nick: "alice" }) });
    aliceHeaders = { "Content-Type": "application/json", "X-Chat-Session": (await jr.json()).session_token };
    const sent = await fetch(baseUrl + "/api/messages", {
      method: "POST",
      headers: aliceHeaders,
      body: JSON.stringify({ channel: "#general", sender: "alice", body: "hello https://example.org/irc :fire:" })
    });
    assert.equal(sent.status, 201);
    const msgId = (await sent.json()).message.id;
    await fetch(baseUrl + "/api/reactions", {
      method: "POST",
      headers: aliceHeaders,
      body: JSON.stringify({ channel: "#general", message_id: msgId, nick: "alice", emoji: "🔥" })
    });

    // Volatile by default: no snapshot written
    assert.equal(fs.existsSync(snapshotPath), false);

    // Non-admin rejection on every recovery/export endpoint
    for (const [m, p] of [
      ["GET", "/api/admin/recovery"],
      ["POST", "/api/admin/auto-recovery"],
      ["POST", "/api/admin/save-snapshot"],
      ["POST", "/api/admin/clear-snapshot"],
      ["GET", "/api/admin/export-chat?format=json"],
      ["GET", "/api/admin/export-chat?format=txt"]
    ]) {
      const r = await fetch(baseUrl + p, {
        method: m,
        headers: { "Content-Type": "application/json", "X-Host-Session": "forged-session" },
        body: m === "POST" ? JSON.stringify({ enabled: true }) : undefined
      });
      assert.equal(r.status, 403, p);
      assert.equal((await r.json()).code, "UNAUTHORIZED_NOT_ROOT_ADMIN", p);
    }
    assert.equal(fs.existsSync(snapshotPath), false);

    let session = await hostLogin(baseUrl);
    const hostHeaders = { "Content-Type": "application/json", "X-Host-Session": session };

    const st0 = await (await fetch(baseUrl + "/api/admin/recovery", { headers: hostHeaders })).json();
    assert.equal(st0.status.auto_recovery, false);
    assert.equal(st0.status.mode, "volatile");

    // Host export JSON
    const exJson = await fetch(baseUrl + "/api/admin/export-chat?format=json", { headers: hostHeaders });
    assert.equal(exJson.status, 200);
    assert.match(exJson.headers.get("content-disposition") || "", /attachment; filename="dnis-irc-chat-recover-.*\.json"/);
    const archive = await exJson.json();
    assert.equal(archive.message_count, 1);
    assert.ok(archive.speakers.includes("alice"));
    const general = archive.channels.find((c) => c.name === "#general");
    assert.equal(general.messages[0].hyperlinks[0], "https://example.org/irc");
    assert.deepEqual(general.messages[0].reactions["🔥"], ["alice"]);

    // Host export TXT (+ markdown)
    const exTxt = await fetch(baseUrl + "/api/admin/export-chat?format=txt", { headers: hostHeaders });
    assert.equal(exTxt.status, 200);
    assert.match(exTxt.headers.get("content-type"), /text\/plain/);
    const txt = await exTxt.text();
    assert.ok(txt.includes("<alice> hello https://example.org/irc"));
    assert.ok(txt.includes("🔥 (alice)"));
    const exMd = await fetch(baseUrl + "/api/admin/export-chat?format=md", { headers: hostHeaders });
    assert.equal(exMd.status, 200);
    assert.ok((await exMd.text()).includes("**alice**"));
    const badFmt = await fetch(baseUrl + "/api/admin/export-chat?format=exe", { headers: hostHeaders });
    assert.equal(badFmt.status, 400);

    // Manual save while OFF
    const manual = await fetch(baseUrl + "/api/admin/save-snapshot", { method: "POST", headers: hostHeaders, body: "{}" });
    assert.equal(manual.status, 200);
    assert.equal((await manual.json()).status.snapshot_trigger, "manual");
    assert.equal(fs.existsSync(snapshotPath), true);

    // Toggle Auto-Recovery ON
    const on = await fetch(baseUrl + "/api/admin/auto-recovery", { method: "POST", headers: hostHeaders, body: JSON.stringify({ enabled: true }) });
    assert.equal(on.status, 200);
    assert.equal((await on.json()).status.auto_recovery, true);
    await fetch(baseUrl + "/api/messages", {
      method: "POST",
      headers: aliceHeaders,
      body: JSON.stringify({ channel: "#general", sender: "alice", body: "second message survives restart" })
    });
    const snap = JSON.parse(fs.readFileSync(snapshotPath, "utf8"));
    assert.equal(snap.trigger, "auto");
    assert.equal(snap.signature_hex.length, 128);

    // Restart daemon: history restored
    await instance.stop();
    instance = createIrcServer({ host: "127.0.0.1", port: 0, label: "recover", stateDir: tmpDir });
    baseUrl = await instance.start();
    const hist = await (await fetch(baseUrl + "/api/channels/" + encodeURIComponent("#general") + "/messages")).json();
    assert.equal(hist.channel.messages.length, 2);
    assert.ok(hist.channel.messages.some((m) => m.body.includes("survives restart")));

    session = await hostLogin(baseUrl);
    const hostHeaders2 = { "Content-Type": "application/json", "X-Host-Session": session };
    const stAfter = await (await fetch(baseUrl + "/api/admin/recovery", { headers: hostHeaders2 })).json();
    assert.equal(stAfter.status.auto_recovery, true);
    assert.equal(stAfter.status.restored_from_snapshot, true);

    // Toggle OFF + clear disk snapshot
    const off = await fetch(baseUrl + "/api/admin/auto-recovery", { method: "POST", headers: hostHeaders2, body: JSON.stringify({ enabled: false }) });
    assert.equal(off.status, 200);
    assert.equal((await off.json()).status.auto_recovery, false);
    const cleared = await fetch(baseUrl + "/api/admin/clear-snapshot", { method: "POST", headers: hostHeaders2, body: "{}" });
    assert.equal(cleared.status, 200);
    assert.equal((await cleared.json()).cleared, true);
    assert.equal(fs.existsSync(snapshotPath), false);

    // Restart again: volatile, history gone
    await instance.stop();
    instance = createIrcServer({ host: "127.0.0.1", port: 0, label: "recover", stateDir: tmpDir });
    baseUrl = await instance.start();
    const hist2 = await (await fetch(baseUrl + "/api/channels/" + encodeURIComponent("#general") + "/messages")).json();
    assert.equal(hist2.channel.messages.length, 0);
  } finally {
    await instance.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
