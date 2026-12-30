import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import crypto from "node:crypto";
import os from "node:os";
import { parseElysiumAddress, deriveUnifiedIrcHostId, sanitizeUrl, createIrcServer } from "../src/index.js";

describe("CONTRACT-v2 §3: Canonical Address Parser & exact 14-char sanitize.js", () => {
  it("passes all 48 shared vectors byte-identical to container", () => {
    const raw = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), "test-vectors/elysium-address-v1.json"), "utf8"));
    assert.ok(raw.vectors.length >= 44);
    for (const v of raw.vectors) {
      const actual = parseElysiumAddress(v.input);
      for (const [k, expectedVal] of Object.entries(v.expected)) {
        assert.deepEqual(actual[k], expectedVal, v.id + " (" + v.input + ") field " + k);
      }
    }
  });

  it("enforces exact 14-char case-sensitive Base58 in sanitizeUrl", () => {
    assert.equal(sanitizeUrl("elysium-irc://hub.KUz9JL2g3AFo1F.elysium").safe, true);
    assert.equal(sanitizeUrl("elysium://maxim.KUz9JL2g3AFo1F.elysium").safe, true);
    assert.equal(sanitizeUrl("elysium-irc://hub.KUz9JL2g3AFo1").safe, false);
    assert.equal(sanitizeUrl("elysium-irc://hub.KUz9JL2g3AFo1FF").safe, false);
    assert.equal(sanitizeUrl("elysium-irc://hub.0Uz9JL2g3AFo1F").safe, false);
  });

  it("derives deterministic 14-char Base58 unified IRC host ID", () => {
    const id = deriveUnifiedIrcHostId(Buffer.alloc(32, 7), "MyHub");
    assert.equal(id.length, 14);
    assert.match(id, /^[1-9A-HJ-NP-Za-km-z]{14}$/);
    assert.equal(id, deriveUnifiedIrcHostId(Buffer.alloc(32, 7), "myhub"));
  });
});

describe("CONTRACT-v2 IRC /health v2, ML-DSA-65 signed router registration & private visibility", () => {
  it("exposes /health v2 fields and signs POST /api/register-service with Ed25519 + ML-DSA-65", async () => {
    let receivedReg = null;
    const mockRouter = http.createServer((req, res) => {
      if (req.url === "/api/register-service" && req.method === "POST") {
        let body = "";
        req.on("data", (c) => { body += c; });
        req.on("end", () => {
          receivedReg = JSON.parse(body);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
        });
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => mockRouter.listen(0, "127.0.0.1", r));
    const routerPort = mockRouter.address().port;
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "irc-v2-"));
    const srv = createIrcServer({
      host: "127.0.0.1",
      port: 0,
      label: "v2hub",
      stateDir: tmp,
      visibility: "private",
      routerUrl: "http://127.0.0.1:" + routerPort,
      registerWithRouter: true,
      routerRetryMs: 60000
    });
    try {
      const url = await srv.start();
      for (let i = 0; i < 20 && !receivedReg; i++) await new Promise((r) => setTimeout(r, 50));
      const health = await (await fetch(url + "/health")).json();
      assert.equal(health.ok, true);
      assert.equal(health.contractVersion, 2);
      assert.equal(health.containerRole, "irc-forum");
      assert.equal(health.containerMode, "irc-forum");
      assert.equal(health.visibility, "private");
      assert.equal(health.mlDsaEnabled, true);
      assert.equal(health.registeredWithRouter, true);

      // Verify signed registration included both Ed25519 and ML-DSA-65 signatures
      assert.ok(receivedReg);
      assert.ok(receivedReg.ircRootClassicalPublicKeyPem);
      assert.ok(receivedReg.ircRootPqcPublicKeyHex);
      assert.ok(receivedReg.signature.classicalSigBase64);
      assert.ok(receivedReg.signature.pqcSignatureHex);
      assert.equal(receivedReg.signature.pqcSignatureHex.length, 6618);

      // Private visibility blocks unauthenticated caller with HTTP 403
      const blocked = await fetch(url + "/api/state", { headers: { accept: "application/json" } });
      assert.equal(blocked.status, 403);
      const blockedJson = await blocked.json();
      assert.equal(blockedJson.error, "Private container");
      assert.equal(blockedJson.scope, "target-only");
    } finally {
      await srv.stop();
      await new Promise((r) => mockRouter.close(r));
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("PLAN-v2 IRC Gopher server, relay search & owner private view", () => {
  it("serves RFC 1436 Gopher menu with zero IP leak, rejects CRLF/traversal, and relays /api/gopher-search", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "irc-gopher-"));
    const srv = createIrcServer({
      host: "127.0.0.1",
      port: 0,
      label: "gophub",
      stateDir: tmp,
      visibility: "public",
      registerWithRouter: false
    });
    try {
      const url = await srv.start();
      const health = await (await fetch(url + "/health")).json();
      assert.equal(health.gopherEnabled, true);
      assert.equal(health.gopherRelayEnabled, true);

      const menuRes = await fetch(url + "/gopher/");
      assert.equal(menuRes.status, 200);
      const menuText = await menuRes.text();
      assert.ok(menuText.includes(".elysium\t70\r\n"));
      assert.ok(menuText.endsWith(".\r\n"));
      assert.ok(!/\b127\.0\.0\.1\b/.test(menuText));

      const aboutRes = await fetch(url + "/gopher/about");
      assert.equal(aboutRes.status, 200);
      assert.ok((await aboutRes.text()).includes("ElysiumX2 DNIS IRC Gopher Node"));

      // Reject path traversal & CRLF injection (G2/G4)
      const trav = await fetch(url + "/gopher/..%2fetc%2fpasswd");
      assert.equal(trav.status, 403);
      const crlf = await fetch(url + "/gopher/foo%0d%0abar");
      assert.equal(crlf.status, 403);

      // /api/gopher-search returns structured local results & gopherMenu
      const searchRes = await (await fetch(url + "/api/gopher-search?q=")).json();
      assert.equal(searchRes.ok, true);
      assert.ok(Array.isArray(searchRes.results));
      assert.ok(typeof searchRes.gopherMenu === "string");
    } finally {
      await srv.stop();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("enforces owner-only private view with Ed25519 + ML-DSA-65 challenge/session and replay protection", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "irc-priv-"));
    const srv = createIrcServer({
      host: "127.0.0.1",
      port: 0,
      label: "privhub",
      stateDir: tmp,
      visibility: "private",
      registerWithRouter: false
    });
    try {
      const url = await srv.start();
      const health = await (await fetch(url + "/health")).json();
      assert.equal(health.privateViewEnabled, true);

      // Non-owner blocked with 403 on /private, /gopher/, /api/gopher-search
      for (const p of ["/private", "/gopher/", "/api/gopher-search?q="]) {
        const r = await fetch(url + p, { headers: { accept: "application/json" } });
        assert.equal(r.status, 403, "non-owner blocked on " + p);
      }

      // Owner requests challenge & signs with persisted Ed25519 + ML-DSA-65 keys
      const chRes = await (await fetch(url + "/api/private-view/challenge", { method: "POST" })).json();
      assert.equal(chRes.ok, true);
      const keys = JSON.parse(fs.readFileSync(path.join(tmp, "irc-hybrid-signing-keys.json"), "utf8"));
      const lp16 = (x) => { const b = Buffer.from(x, "utf8"); const l = Buffer.alloc(2); l.writeUInt16BE(b.length, 0); return Buffer.concat([l, b]); };
      const transcript = crypto.createHash("sha3-256").update(Buffer.concat([
        lp16("ElysiumX2/DNIS/IrcPrivateViewAuth/v1"),
        lp16(chRes.nodeAddress),
        lp16(chRes.challengeId),
        lp16(chRes.nonceHex)
      ])).digest();
      const classicalSigBase64 = crypto.sign(null, transcript, crypto.createPrivateKey(keys.ed25519PrivateKeyPem)).toString("base64");
      const pqcSignatureHex = crypto.sign(null, transcript, crypto.createPrivateKey({ key: Buffer.from(keys.mlDsaPrivateKeyHex, "hex"), format: "der", type: "pkcs8" })).toString("hex");

      const sessRes = await (await fetch(url + "/api/private-view/session", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ challengeId: chRes.challengeId, signature: { classicalSigBase64, pqcSignatureHex } })
      })).json();
      assert.equal(sessRes.ok, true);
      assert.equal(sessRes.sessionToken.length, 64);

      // Replay of same challengeId is rejected (single-use)
      const replayRes = await fetch(url + "/api/private-view/session", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ challengeId: chRes.challengeId, signature: { classicalSigBase64, pqcSignatureHex } })
      });
      assert.equal(replayRes.status, 403);

      // Authenticated owner gets 200 on /private and /gopher/
      const privView = await fetch(url + "/private", { headers: { "x-elysium-private-session": sessRes.sessionToken } });
      assert.equal(privView.status, 200);
      assert.ok((await privView.text()).includes("ElysiumX² IRC Owner Private View"));

      const ownerGopher = await fetch(url + "/gopher/", { headers: { "x-elysium-private-session": sessRes.sessionToken } });
      assert.equal(ownerGopher.status, 200);
    } finally {
      await srv.stop();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
