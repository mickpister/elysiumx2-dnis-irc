import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { spawnSync } from "node:child_process";
import { createIrcServer } from "../src/server.js";
import { base58Encode, deriveIrcHostAddressFromPrivateKeyPem, generateIrcWizardCompleteScript } from "../src/wizard-script.js";

function tmp(name) {
  return fs.mkdtempSync(path.join(os.tmpdir(), "dnis-irc-w15-" + name + "-"));
}

function rawRequest(baseUrl, { method = "GET", pathname = "/", headers = {}, body = null }) {
  const u = new URL(baseUrl);
  return new Promise((resolve, reject) => {
    const req = http.request({ host: u.hostname, port: u.port, method, path: pathname, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const buf = Buffer.concat(chunks);
        let json = null;
        try { json = JSON.parse(buf.toString("utf8")); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, body: buf, json });
      });
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

async function localToken(baseUrl) {
  const r = await fetch(baseUrl + "/api/host/local-auto-sign-token");
  assert.equal(r.status, 200);
  return (await r.json()).local_auto_sign_token;
}

async function join(baseUrl, nick) {
  const r = await fetch(baseUrl + "/api/join", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ nick }) });
  assert.equal(r.status, 200);
  return (await r.json()).session_token;
}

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

async function challenge(baseUrl) {
  return (await (await fetch(baseUrl + "/api/host/challenge")).json()).challenge;
}

// ---------------- 1. DNS rebinding ----------------
test("DNS rebinding: forged Host / Origin / cross-site local root-key signing is rejected with 403; token file is 0600", async () => {
  const dir = tmp("rebind");
  const inst = createIrcServer({ host: "127.0.0.1", port: 0, label: "rebind", stateDir: dir, registerWithRouter: false });
  const baseUrl = await inst.start();
  const port = new URL(baseUrl).port;
  try {
    const tokenPath = path.join(dir, ".local-auto-sign-token");
    assert.ok(fs.existsSync(tokenPath));
    assert.equal(fs.statSync(tokenPath).mode & 0o777, 0o600);
    const token = fs.readFileSync(tokenPath, "utf8").trim();
    assert.equal(token.length, 64);
    assert.equal(await localToken(baseUrl), token);

    const attack = async (headers) => {
      const ch = await challenge(baseUrl);
      return rawRequest(baseUrl, {
        method: "POST",
        pathname: "/api/host/auth",
        headers: { "Content-Type": "application/json", "X-Local-Auto-Sign-Token": token, ...headers },
        body: JSON.stringify({ challenge: ch, use_local_root_key: true })
      });
    };

    const forgedHost = await attack({ Host: "evil.test" });
    assert.equal(forgedHost.status, 403, JSON.stringify(forgedHost.json));
    assert.equal(forgedHost.json.host_session, undefined);

    const forgedHostPort = await attack({ Host: "evil.test:" + port });
    assert.equal(forgedHostPort.status, 403);

    const forgedOrigin = await attack({ Origin: "https://evil.test" });
    assert.equal(forgedOrigin.status, 403, JSON.stringify(forgedOrigin.json));

    const rebindOrigin = await attack({ Host: "evil.test:" + port, Origin: "http://evil.test:" + port });
    assert.equal(rebindOrigin.status, 403);

    const crossSite = await attack({ "Sec-Fetch-Site": "cross-site" });
    assert.equal(crossSite.status, 403);

    // Missing token on an otherwise local request is rejected too.
    const ch = await challenge(baseUrl);
    const noToken = await rawRequest(baseUrl, {
      method: "POST",
      pathname: "/api/host/auth",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challenge: ch, use_local_root_key: true })
    });
    assert.equal(noToken.status, 403);
    assert.equal(noToken.json.code, "LOCAL_AUTO_SIGN_TOKEN_REQUIRED");

    // Token endpoint never serves foreign origins / rebinding hosts.
    for (const headers of [{ Host: "evil.test:" + port }, { Origin: "https://evil.test" }, { "Sec-Fetch-Site": "cross-site" }]) {
      const r = await rawRequest(baseUrl, { pathname: "/api/host/local-auto-sign-token", headers });
      assert.equal(r.status, 403, JSON.stringify(headers));
      assert.ok(!r.body.toString("utf8").includes(token));
    }

    // Legitimate same-origin local UI flow succeeds.
    const okCh = await challenge(baseUrl);
    const ok = await rawRequest(baseUrl, {
      method: "POST",
      pathname: "/api/host/auth",
      headers: {
        "Content-Type": "application/json",
        Host: "localhost:" + port,
        Origin: "http://localhost:" + port,
        "Sec-Fetch-Site": "same-origin",
        "X-Local-Auto-Sign-Token": token
      },
      body: JSON.stringify({ challenge: okCh, use_local_root_key: true })
    });
    assert.equal(ok.status, 200, JSON.stringify(ok.json));
    assert.ok(ok.json.host_session);

    // Explicit root-key signature (no local helper) still works without the token.
    const persisted = JSON.parse(fs.readFileSync(path.join(dir, "host_root_identity.json"), "utf8"));
    const seed = Buffer.from(persisted.secret_key_hex, "hex");
    const pk = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
    const ch2 = await challenge(baseUrl);
    const sig = crypto.sign(null, Buffer.from("ELYSIUM-IRC-HOST-CHALLENGE|v1|" + ch2), pk).toString("hex");
    const signed = await fetch(baseUrl + "/api/host/auth", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ challenge: ch2, signature_hex: sig }) });
    assert.equal(signed.status, 200);
  } finally {
    await inst.stop();
  }
  assert.ok(!fs.existsSync(path.join(dir, ".local-auto-sign-token")), "per-boot token removed on shutdown");
});

// ---------------- 2. Base58 ----------------
function rustBase58ViaCore(privPem, label) {
  const dir = tmp("b58");
  fs.mkdirSync(path.join(dir, "keys"));
  fs.writeFileSync(path.join(dir, "keys", "host_root_private_key.pem"), privPem);
  const bin = path.resolve("rust-core/target/debug/dnis-irc-core");
  const out = spawnSync(fs.existsSync(bin) ? bin : path.resolve("rust-core/target/release/dnis-irc-core"), ["--info", "--label", label, "--state-dir", path.join(dir, "data"), "--keys-dir", path.join(dir, "keys")], { encoding: "utf8" });
  assert.equal(out.status, 0, out.stderr);
  return JSON.parse(out.stdout).certificate.address;
}

test("JS base58Encode preserves leading zero bytes and matches the Rust core address derivation", () => {
  assert.equal(base58Encode(Buffer.from([0x00])), "1");
  assert.equal(base58Encode(Buffer.from([0x00, 0x00])), "11");
  assert.equal(base58Encode(Buffer.from([0x00, 0x00, 0x01])), "112");
  assert.equal(base58Encode(Buffer.from("hello world")), "StV1DL6CwTryKyV");
  assert.equal(base58Encode(Buffer.alloc(0)), "");

  const found = { 1: null, 2: null, normal: null };
  for (let i = 0; i < 5000000 && !(found[1] && found[2] && found.normal); i++) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    const label = "b58";
    const pub = publicKey.export({ type: "spki", format: "der" }).subarray(-32);
    const digest = crypto.createHash("sha3-256").update(Buffer.concat([Buffer.from("elysium-irc-address-v1:"), pub, Buffer.from(":"), Buffer.from(label)])).digest();
    const priv = privateKey.export({ type: "pkcs8", format: "pem" });
    if (digest[0] === 0 && digest[1] === 0) found[2] ||= priv;
    else if (digest[0] === 0) found[1] ||= priv;
    else if (i < 5) found.normal ||= priv;
  }
  assert.ok(found[1] && found[2] && found.normal, "found keys with leading 0x00, 0x00 0x00 and normal digests");
  for (const [kind, priv] of Object.entries(found)) {
    const js = deriveIrcHostAddressFromPrivateKeyPem(priv, "b58");
    const rust = rustBase58ViaCore(priv, "b58");
    assert.equal(js, rust, "JS and Rust addresses identical for " + kind);
    if (kind === "1") assert.ok(js.startsWith("elysium-irc://b58.1"));
    if (kind === "2") assert.ok(js.startsWith("elysium-irc://b58.11"));
  }
});

// ---------------- 3. Session files ----------------
const TEN_MB = 10 * 1024 * 1024;

async function upload(baseUrl, headers, bytes, name, type = "application/octet-stream", channel = "#general") {
  const res = await fetch(baseUrl + "/api/files", {
    method: "POST",
    headers: { ...headers, "Content-Type": type, "X-File-Name": encodeURIComponent(name), "X-Channel": encodeURIComponent(channel) },
    body: bytes
  });
  return { status: res.status, data: await res.json().catch(() => ({})) };
}

test("session files: 10 MB upload ok, >10 MB rejected 413, sanitization, attachment download, session required", async () => {
  const dir = tmp("files");
  const inst = createIrcServer({ host: "127.0.0.1", port: 0, label: "files", stateDir: dir, registerWithRouter: false });
  const baseUrl = await inst.start();
  try {
    const anon = await fetch(baseUrl + "/api/files");
    assert.equal(anon.status, 403);

    const tok = await join(baseUrl, "alice");
    const alice = { "X-Chat-Session": tok };
    const big = crypto.randomBytes(TEN_MB);
    const up = await upload(baseUrl, alice, big, "../../etc/<script>evil<\/script>.bin");
    assert.equal(up.status, 201, JSON.stringify(up.data));
    assert.equal(up.data.file.size, TEN_MB);
    assert.equal(up.data.file.sha256, crypto.createHash("sha256").update(big).digest("hex"));
    assert.ok(!up.data.file.filename.includes("/") && !up.data.file.filename.startsWith("."));
    assert.ok(up.data.message.file && up.data.message.file.id === up.data.file.id);

    const tooBig = await upload(baseUrl, alice, Buffer.alloc(TEN_MB + 1), "huge.bin");
    assert.equal(tooBig.status, 413, JSON.stringify(tooBig.data));

    const html = await upload(baseUrl, alice, Buffer.from("<script>alert(1)<\/script>"), "x.html", "text/html");
    assert.equal(html.status, 201);
    assert.equal(html.data.file.mime_type, "text/html");

    const dl = await fetch(baseUrl + "/api/files/" + html.data.file.id, { headers: alice });
    assert.equal(dl.status, 200);
    assert.match(dl.headers.get("content-disposition"), /^attachment;/);
    assert.equal(dl.headers.get("x-content-type-options"), "nosniff");
    assert.equal(dl.headers.get("content-type"), "application/octet-stream");
    assert.equal(await dl.text(), "<script>alert(1)<\/script>");

    const dlBig = await fetch(baseUrl + "/api/files/" + up.data.file.id, { headers: alice });
    const got = Buffer.from(await dlBig.arrayBuffer());
    assert.ok(got.equals(big));

    const noSession = await fetch(baseUrl + "/api/files/" + up.data.file.id);
    assert.equal(noSession.status, 403);

    const list = await (await fetch(baseUrl + "/api/files?channel=%23general", { headers: alice })).json();
    assert.equal(list.files.length, 2);
    assert.equal(list.storage, "volatile-ram-live-session");

    const msgs = await (await fetch(baseUrl + "/api/channels/%23general/messages")).json();
    assert.ok(msgs.channel.messages.some((m) => m.file && m.file.id === up.data.file.id));
  } finally {
    await inst.stop();
  }
});

test("session files: volatile loss on fresh restart without save; preserved across sole-host Save Snapshot -> Restore", async () => {
  const dir = tmp("files-snap");
  let inst = createIrcServer({ host: "127.0.0.1", port: 0, label: "snapfiles", stateDir: dir, registerWithRouter: false });
  let baseUrl = await inst.start();
  const payload = crypto.randomBytes(300 * 1024);
  let savedId;
  let session1;
  try {
    const tok = await join(baseUrl, "bob");
    const up = await upload(baseUrl, { "X-Chat-Session": tok }, payload, "report.pdf", "application/pdf");
    assert.equal(up.status, 201);
    savedId = up.data.file.id;
    session1 = (await (await fetch(baseUrl + "/api/files", { headers: { "X-Chat-Session": tok } })).json()).live_session_id;
    const host = await hostLogin(baseUrl);
    const save = await fetch(baseUrl + "/api/admin/save-snapshot", { method: "POST", headers: { "X-Host-Session": host } });
    assert.equal(save.status, 200);
    const snap = JSON.parse(fs.readFileSync(path.join(dir, "chat-snapshot.json"), "utf8"));
    assert.equal(snap.state.files.length, 1);
    assert.equal(snap.state.files[0].sha256, crypto.createHash("sha256").update(payload).digest("hex"));

    const exp = await (await fetch(baseUrl + "/api/admin/export-chat?format=json&download=0", { headers: { "X-Host-Session": host } })).json();
    assert.equal(exp.shared_file_count, 1);
    assert.equal(exp.shared_files[0].filename, "report.pdf");
  } finally {
    await inst.stop();
  }

  // Fresh restart, Auto-Recovery OFF: nothing auto-loaded, files volatile-lost until host restores.
  inst = createIrcServer({ host: "127.0.0.1", port: 0, label: "snapfiles", stateDir: dir, registerWithRouter: false });
  baseUrl = await inst.start();
  try {
    const tok = await join(baseUrl, "bob");
    const list = await (await fetch(baseUrl + "/api/files", { headers: { "X-Chat-Session": tok } })).json();
    assert.equal(list.files.length, 0, "unsaved volatile session files are gone after restart");
    assert.notEqual(list.live_session_id, session1);
    const gone = await fetch(baseUrl + "/api/files/" + savedId, { headers: { "X-Chat-Session": tok } });
    assert.equal(gone.status, 404);

    const nonHost = await fetch(baseUrl + "/api/admin/restore-snapshot", { method: "POST", headers: { "X-Chat-Session": tok } });
    assert.equal(nonHost.status, 403);

    const host = await hostLogin(baseUrl);
    const restore = await fetch(baseUrl + "/api/admin/restore-snapshot", { method: "POST", headers: { "X-Host-Session": host } });
    assert.equal(restore.status, 200, await restore.clone().text());
    const list2 = await (await fetch(baseUrl + "/api/files", { headers: { "X-Chat-Session": tok } })).json();
    assert.equal(list2.files.length, 1);
    assert.equal(list2.files[0].id, savedId);
    const dl = await fetch(baseUrl + "/api/files/" + savedId, { headers: { "X-Chat-Session": tok } });
    assert.equal(dl.status, 200);
    assert.ok(Buffer.from(await dl.arrayBuffer()).equals(payload));
    const msgs = await (await fetch(baseUrl + "/api/channels/%23general/messages")).json();
    assert.ok(msgs.channel.messages.some((m) => m.file && m.file.id === savedId), "file card restored in chat history");
  } finally {
    await inst.stop();
  }
});

test("session files: Auto-Recovery ON preserves shared files automatically across restart", async () => {
  const dir = tmp("files-auto");
  let inst = createIrcServer({ host: "127.0.0.1", port: 0, label: "autofiles", stateDir: dir, registerWithRouter: false });
  let baseUrl = await inst.start();
  const payload = Buffer.from("auto recovery payload");
  let id;
  try {
    const host = await hostLogin(baseUrl);
    const on = await fetch(baseUrl + "/api/admin/auto-recovery", { method: "POST", headers: { "Content-Type": "application/json", "X-Host-Session": host }, body: JSON.stringify({ enabled: true }) });
    assert.equal(on.status, 200);
    const up = await upload(baseUrl, { "X-Host-Session": host }, payload, "auto.txt", "text/plain");
    assert.equal(up.status, 201);
    id = up.data.file.id;
  } finally {
    await inst.stop();
  }
  inst = createIrcServer({ host: "127.0.0.1", port: 0, label: "autofiles", stateDir: dir, registerWithRouter: false });
  baseUrl = await inst.start();
  try {
    const host = await hostLogin(baseUrl);
    const dl = await fetch(baseUrl + "/api/files/" + id, { headers: { "X-Host-Session": host } });
    assert.equal(dl.status, 200);
    assert.equal(await dl.text(), payload.toString());
  } finally {
    await inst.stop();
  }
});

test("session files: lost on restart when never saved", async () => {
  const dir = tmp("files-nosave");
  let inst = createIrcServer({ host: "127.0.0.1", port: 0, label: "nosave", stateDir: dir, registerWithRouter: false });
  let baseUrl = await inst.start();
  try {
    const tok = await join(baseUrl, "carol");
    assert.equal((await upload(baseUrl, { "X-Chat-Session": tok }, Buffer.from("ephemeral"), "e.txt")).status, 201);
  } finally {
    await inst.stop();
  }
  inst = createIrcServer({ host: "127.0.0.1", port: 0, label: "nosave", stateDir: dir, registerWithRouter: false });
  baseUrl = await inst.start();
  try {
    const tok = await join(baseUrl, "carol");
    const list = await (await fetch(baseUrl + "/api/files", { headers: { "X-Chat-Session": tok } })).json();
    assert.equal(list.files.length, 0);
    assert.ok(!fs.existsSync(path.join(dir, "chat-snapshot.json")));
  } finally {
    await inst.stop();
  }
});

// ---------------- 4. DNIS router registration ----------------
test("DNIS router auto-registration: registers irc service, non-fatal when router down, re-registers when router starts later", async () => {
  let received = [];
  const router = http.createServer((req, res) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => {
      received.push({ url: req.url, body: JSON.parse(b || "{}") });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  // Reserve a free port for the router, keep it closed initially.
  await new Promise((r) => router.listen(0, "127.0.0.1", r));
  const routerPort = router.address().port;
  await new Promise((r) => router.close(r));

  const dir = tmp("router");
  const inst = createIrcServer({ host: "127.0.0.1", port: 0, label: "router", stateDir: dir, routerUrl: "http://127.0.0.1:" + routerPort, routerRetryMs: 1000 });
  const baseUrl = await inst.start();
  try {
    await new Promise((r) => setTimeout(r, 300));
    let st = await (await fetch(baseUrl + "/api/dnis-router-status")).json();
    assert.equal(st.registered, false, "router down is non-fatal");

    await new Promise((r) => router.listen(routerPort, "127.0.0.1", r));
    for (let i = 0; i < 40 && received.length === 0; i++) await new Promise((r) => setTimeout(r, 100));
    assert.ok(received.length >= 1, "re-registered after router started");
    const reg = received[0];
    assert.equal(reg.url, "/api/register-service");
    assert.equal(reg.body.service, "irc");
    assert.equal(reg.body.protocol, "elysium-irc");
    assert.equal(reg.body.endpoint, baseUrl.replace("127.0.0.1", "127.0.0.1"));
    assert.ok(reg.body.hostAddress.startsWith("elysium-irc://router."));
    st = await (await fetch(baseUrl + "/api/dnis-router-status?reregister=1")).json();
    assert.equal(st.registered, true);
  } finally {
    await inst.stop();
    await new Promise((r) => router.close(r));
  }
});

test("wizard scripts create the IRC container's own BusyBox root separate from the Linux/web DNIS container", () => {
  for (const platform of ["termux", "ish", "macos", "windows-ps", "windows-wsl"]) {
    const r = generateIrcWizardCompleteScript({ platform, label: "chat" });
    assert.ok(r.script.includes("busybox-root"), platform);
    assert.ok(r.script.includes("networkIntegrationId"), platform);
    assert.ok(r.script.includes("DNIS_ROUTER_URL"), platform);
    assert.ok(!/(mkdir|CONTAINER_ROOT=|ContainerRoot =)[^\n]*[\\/]\.elysiumx2-dnis[\\/]/.test(r.script), platform + " never writes into the Linux/web DNIS container");
  }
  const mac = generateIrcWizardCompleteScript({ platform: "macos", label: "chat" }).script;
  assert.ok(mac.includes("sandbox-exec") && mac.includes("native macOS sandbox-exec launch sandbox"));
});
