import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { spawnSync } from "node:child_process";
import { createIrcServer } from "../src/server.js";
import { deriveIrcHostAddressFromPrivateKeyPem, generateIrcWizardCompleteScript } from "../src/wizard-script.js";

const JSON_HEADERS = { "Content-Type": "application/json" };

function tmpContainer(name) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "dnis-irc-" + name + "-"));
  fs.mkdirSync(path.join(root, "keys"));
  fs.mkdirSync(path.join(root, "data"));
  return root;
}

async function post(url, body, headers = {}) {
  const res = await fetch(url, { method: "POST", headers: { ...JSON_HEADERS, ...headers }, body: JSON.stringify(body) });
  return { status: res.status, data: await res.json().catch(() => ({})) };
}

async function join(baseUrl, nick) {
  const r = await post(baseUrl + "/api/join", { nick });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  return { "X-Chat-Session": r.data.session_token };
}

function rootPrivateKeyFromState(dataDir) {
  const persisted = JSON.parse(fs.readFileSync(path.join(dataDir, "host_root_identity.json"), "utf8"));
  const seed = Buffer.from(persisted.secret_key_hex, "hex");
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  return crypto.createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
}

async function hostLoginLocal(baseUrl) {
  const ch = await (await fetch(baseUrl + "/api/host/challenge")).json();
  const r = await post(baseUrl + "/api/host/auth", { challenge: ch.challenge, use_local_root_key: true }, { "X-Local-Auto-Sign-Token": await localToken(baseUrl) });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  return { "X-Host-Session": r.data.host_session };
}


async function localToken(baseUrl) {
  const r = await fetch(baseUrl + "/api/host/local-auto-sign-token");
  return (await r.json()).local_auto_sign_token;
}

test("wizard keys/ PEM becomes the core identity; launchers pass DNIS_IRC_KEYS_DIR; derived hostAddress is canonical", async () => {
  const root = tmpContainer("keys");
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const privPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const pubPem = publicKey.export({ type: "spki", format: "pem" });
  fs.writeFileSync(path.join(root, "keys", "host_root_private_key.pem"), privPem);
  fs.writeFileSync(path.join(root, "keys", "host_root_cert.pem"), pubPem);
  const derived = deriveIrcHostAddressFromPrivateKeyPem(privPem, "wizardhub");
  assert.match(derived, /^elysium-irc:\/\/wizardhub\.[1-9A-HJ-NP-Za-km-z]{14}$/);
  fs.writeFileSync(path.join(root, "container.json"), JSON.stringify({ label: "wizardhub", hostAddress: derived, port: 17780, autoRecovery: false }));

  const instance = createIrcServer({ host: "127.0.0.1", port: 0, label: "wizardhub", stateDir: path.join(root, "data"), keysDir: path.join(root, "keys") });
  const baseUrl = await instance.start();
  try {
    const id = await (await fetch(baseUrl + "/api/identity")).json();
    assert.equal(id.certificate.address, derived);
    const rawPub = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("hex");
    assert.equal(id.certificate.public_key_hex, rawPub);

    const svc = await (await fetch(baseUrl + "/api/dnis-service")).json();
    assert.equal(svc.service, "irc");
    assert.equal(svc.protocol, "elysium-irc");
    assert.equal(svc.hostAddress, derived);
    assert.equal(svc.rootPublicKeyHex, rawPub);
    assert.equal(svc.status, "online");
    assert.equal(svc.containerLabel, "wizardhub");
    assert.equal(svc.soleAdminEnforced, true);
    assert.equal(svc.port, Number(new URL(baseUrl).port));
  } finally {
    await instance.stop();
  }

  for (const platform of ["termux", "ish", "macos", "windows-wsl", "windows-ps"]) {
    const w = generateIrcWizardCompleteScript({ platform, label: "wizardhub", rootPrivateKeyPem: privPem, rootCertPem: pubPem });
    assert.equal(w.hostAddress, derived);
    assert.match(w.script, /DNIS_IRC_KEYS_DIR/);
    assert.ok(!w.script.includes("Host Unlock Token"));
    const cert = w.containerLayout.find((x) => x.item === "root-certificate");
    if (platform !== "windows-ps") assert.equal(cert.permissions, "chmod 600");
  }
  assert.throws(
    () => generateIrcWizardCompleteScript({ platform: "macos", label: "wizardhub", rootPrivateKeyPem: privPem, hostAddress: "elysium-irc://wizardhub.11111111111111" }),
    /does not match the canonical/
  );
  fs.rmSync(root, { recursive: true, force: true });
});

test("conflicting keys/ vs data identity makes the server fail closed", async () => {
  const root = tmpContainer("conflict");
  const a = crypto.generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
  const b = crypto.generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
  fs.writeFileSync(path.join(root, "keys", "host_root_private_key.pem"), a);
  const opts = { host: "127.0.0.1", port: 0, label: "cf", stateDir: path.join(root, "data"), keysDir: path.join(root, "keys") };
  const first = createIrcServer(opts);
  await first.start();
  await first.stop();
  fs.writeFileSync(path.join(root, "keys", "host_root_private_key.pem"), b);
  fs.rmSync(path.join(root, "keys", "host_root_cert.pem"), { force: true });
  const second = createIrcServer(opts);
  await assert.rejects(async () => {
    await second.start();
    await second.bridge.call("get_identity");
  });
  await second.stop().catch(() => {});
  fs.rmSync(root, { recursive: true, force: true });
});

test("root-certificate challenge-response blocks replay, forged signatures, client-chosen nonces and plaintext tokens", async () => {
  const root = tmpContainer("auth");
  const dataDir = path.join(root, "data");
  const instance = createIrcServer({ host: "127.0.0.1", port: 0, label: "authhub", stateDir: dataDir });
  const baseUrl = await instance.start();
  try {
    const key = rootPrivateKeyFromState(dataDir);
    const sign = (nonce) => crypto.sign(null, Buffer.from("ELYSIUM-IRC-HOST-CHALLENGE|v1|" + nonce), key).toString("hex");

    const ch = await (await fetch(baseUrl + "/api/host/challenge")).json();
    assert.equal(ch.ttl_ms, 60000);
    assert.ok(ch.expires_at_ms > Date.now());
    const ok = await post(baseUrl + "/api/host/auth", { challenge: ch.challenge, signature_hex: sign(ch.challenge) });
    assert.equal(ok.status, 200, JSON.stringify(ok.data));
    assert.ok(ok.data.host_session);

    const replay = await post(baseUrl + "/api/host/auth", { challenge: ch.challenge, signature_hex: sign(ch.challenge) });
    assert.equal(replay.status, 403);
    assert.equal(replay.data.code, "CHALLENGE_REPLAYED");

    const ch2 = await (await fetch(baseUrl + "/api/host/challenge")).json();
    const wrongKey = crypto.generateKeyPairSync("ed25519").privateKey;
    const badSig = crypto.sign(null, Buffer.from("ELYSIUM-IRC-HOST-CHALLENGE|v1|" + ch2.challenge), wrongKey).toString("hex");
    const forged = await post(baseUrl + "/api/host/auth", { challenge: ch2.challenge, signature_hex: badSig });
    assert.equal(forged.status, 403);

    const chosen = await post(baseUrl + "/api/host/auth", { challenge: "client-chosen", signature_hex: sign("client-chosen") });
    assert.equal(chosen.status, 403);
    assert.equal(chosen.data.code, "CHALLENGE_UNKNOWN");

    const legacy = await post(baseUrl + "/api/host/auth", { secret: "anything" });
    assert.equal(legacy.status, 403);
    assert.equal(instance.hostAuthSecret, undefined);

    // The signing helper refuses challenges the server did not issue (no arbitrary signing oracle).
    await assert.rejects(() => instance.bridge.call("sign_host_challenge", { challenge: "arbitrary-attacker-payload" }));

    // Sole admin enforcement remains airtight.
    const host = { "X-Host-Session": ok.data.host_session };
    for (const action of ["op", "addadmin", "promote"]) {
      const r = await post(baseUrl + "/api/host/moderate", { action, target: "alice" }, host);
      assert.equal(r.status, 403);
      assert.equal(r.data.code, "SUBORDINATE_ADMIN_FORBIDDEN");
    }
    const unauthRestore = await post(baseUrl + "/api/admin/restore-snapshot", {});
    assert.equal(unauthRestore.status, 403);
  } finally {
    await instance.stop();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("manual snapshot with Auto-Recovery OFF survives restart, restores on demand, and toggling ON does not wipe it", async () => {
  const root = tmpContainer("manual");
  const dataDir = path.join(root, "data");
  const snapshotPath = path.join(dataDir, "chat-snapshot.json");
  let instance = createIrcServer({ host: "127.0.0.1", port: 0, label: "manhub", stateDir: dataDir });
  let baseUrl = await instance.start();
  let host = await hostLoginLocal(baseUrl);
  const alice = await join(baseUrl, "alice");
  assert.equal((await post(baseUrl + "/api/messages", { channel: "#general", sender: "alice", body: "keep me :fire:" }, alice)).status, 201);
  assert.equal((await post(baseUrl + "/api/admin/save-snapshot", {}, host)).status, 200);
  const saved = fs.readFileSync(snapshotPath, "utf8");
  await instance.stop();

  // Restart with Auto-Recovery OFF.
  instance = createIrcServer({ host: "127.0.0.1", port: 0, label: "manhub", stateDir: dataDir });
  baseUrl = await instance.start();
  host = await hostLoginLocal(baseUrl);
  let st = (await (await fetch(baseUrl + "/api/admin/recovery", { headers: host })).json()).status;
  assert.equal(st.auto_recovery, false);
  assert.equal(st.savedSnapshotAvailable, true);
  assert.equal(st.saved_snapshot_message_count, 1);
  assert.equal(st.message_count, 0);

  const restored = await post(baseUrl + "/api/admin/restore-snapshot", {}, host);
  assert.equal(restored.status, 200, JSON.stringify(restored.data));
  let msgs = (await (await fetch(baseUrl + "/api/channels/%23general/messages")).json()).channel.messages;
  assert.equal(msgs.length, 1);
  assert.equal(msgs[0].body, "keep me 🔥");
  await instance.stop();

  // Restart again, then toggle Auto-Recovery ON while live chat is empty.
  instance = createIrcServer({ host: "127.0.0.1", port: 0, label: "manhub", stateDir: dataDir });
  baseUrl = await instance.start();
  host = await hostLoginLocal(baseUrl);
  const on = await post(baseUrl + "/api/admin/auto-recovery", { enabled: true }, host);
  assert.equal(on.status, 200, JSON.stringify(on.data));
  msgs = (await (await fetch(baseUrl + "/api/channels/%23general/messages")).json()).channel.messages;
  assert.equal(msgs.length, 1, "toggling Auto-Recovery ON must restore, not wipe, the manual snapshot");
  const disk = JSON.parse(fs.readFileSync(snapshotPath, "utf8"));
  assert.equal(disk.message_count, JSON.parse(saved).message_count);
  await instance.stop();
  fs.rmSync(root, { recursive: true, force: true });
});

test("session-bound nicknames prevent spoofing; bans/mutes block reactions; topic lock blocks topic edits", async () => {
  const root = tmpContainer("session");
  const instance = createIrcServer({ host: "127.0.0.1", port: 0, label: "seshub", stateDir: path.join(root, "data") });
  const baseUrl = await instance.start();
  try {
    const noSession = await post(baseUrl + "/api/messages", { channel: "#general", sender: "alice", body: "hi" });
    assert.equal(noSession.status, 403);
    assert.equal(noSession.data.code, "SESSION_REQUIRED");

    const alice = await join(baseUrl, "alice");
    const bob = await join(baseUrl, "bob");
    const spoof = await post(baseUrl + "/api/messages", { channel: "#general", sender: "bob", body: "I am bob" }, alice);
    assert.equal(spoof.status, 403);
    assert.equal(spoof.data.code, "NICK_SPOOFING_FORBIDDEN");

    const sent = await post(baseUrl + "/api/messages", { channel: "#general", body: "hello from alice" }, alice);
    assert.equal(sent.status, 201);
    assert.equal(sent.data.message.sender, "alice");
    const msgId = sent.data.message.id;

    const host = await hostLoginLocal(baseUrl);
    const spoofReact = await post(baseUrl + "/api/reactions", { channel: "#general", message_id: msgId, nick: "alice", emoji: "🔥" }, bob);
    assert.equal(spoofReact.status, 403);

    assert.equal((await post(baseUrl + "/api/host/moderate", { action: "mute", target: "bob" }, host)).status, 200);
    const mutedReact = await post(baseUrl + "/api/reactions", { channel: "#general", message_id: msgId, emoji: "🔥" }, bob);
    assert.equal(mutedReact.status, 403);
    assert.equal(mutedReact.data.code, "USER_MUTED");

    const carol = await join(baseUrl, "carol");
    assert.equal((await post(baseUrl + "/api/host/moderate", { action: "ban", target: "carol" }, host)).status, 200);
    // Banned session cannot react (presence removed, ban list enforced).
    const bannedReact = await post(baseUrl + "/api/reactions", { channel: "#general", message_id: msgId, emoji: "👍" }, carol);
    assert.equal(bannedReact.status, 403);

    const lists = await (await fetch(baseUrl + "/api/moderation-lists", { headers: host })).json();
    assert.ok(lists.banned_nicks.includes("carol"));
    assert.ok(lists.muted_nicks.includes("bob"));
    assert.equal((await fetch(baseUrl + "/api/moderation-lists")).status, 403);
    assert.equal((await post(baseUrl + "/api/host/moderate", { action: "unban", target: "carol" }, host)).status, 200);

    assert.equal((await post(baseUrl + "/api/host/moderate", { action: "topic_lock", channel: "#general" }, host)).status, 200);
    const locked = await post(baseUrl + "/api/host/moderate", { action: "set_topic", channel: "#general", topic: "nope" }, host);
    assert.equal(locked.status, 409);
    assert.equal(locked.data.code, "TOPIC_LOCKED");
    assert.equal((await post(baseUrl + "/api/host/moderate", { action: "topic_unlock", channel: "#general" }, host)).status, 200);
    assert.equal((await post(baseUrl + "/api/host/moderate", { action: "set_topic", channel: "#general", topic: "ok" }, host)).status, 200);

    const part = await post(baseUrl + "/api/part", {}, bob);
    assert.equal(part.status, 200);
    assert.equal(part.data.parted, "bob");
    const afterPart = await post(baseUrl + "/api/messages", { channel: "#general", body: "after leave" }, bob);
    assert.equal(afterPart.status, 403);
  } finally {
    await instance.stop();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("Rust core stderr diagnostics are forwarded by the bridge", async () => {
  const src = fs.readFileSync(new URL("../src/rust-bridge.js", import.meta.url), "utf8");
  assert.match(src, /stderr\.on\("data"/);
  assert.match(src, /console\.error/);
  const root = tmpContainer("stderr");
  const r = spawnSync(process.execPath, ["-e", "console.log('noop')"]);
  assert.equal(r.status, 0);
  fs.rmSync(root, { recursive: true, force: true });
});
