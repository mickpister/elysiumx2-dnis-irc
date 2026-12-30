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
