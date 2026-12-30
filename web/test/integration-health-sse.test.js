import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { startEmbeddedIrcDaemon } from "../src/index.js";
import { generateIrcWizardCompleteScript } from "../src/wizard-script.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");

test("GET /health and HEAD /health on embedded IRC daemon match locked contract", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "irc-health-test-"));
  const handle = await startEmbeddedIrcDaemon({
    port: 0,
    label: "healthhub",
    dataDir: tmpDir,
    registerWithRouter: false
  });
  try {
    const res = await fetch(handle.url + "/health");
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.ok, true);
    assert.equal(data.service, "dnis-irc");
    assert.equal(data.version, "1.0.0");
    assert.match(data.hostAddress, /^elysium-irc:\/\/healthhub\./);
    assert.equal(data.ircNetworkId, data.hostAddress.replace(/^elysium-irc:\/\//, ""));
    assert.equal(typeof data.registeredWithRouter, "boolean");

    const headRes = await fetch(handle.url + "/health", { method: "HEAD" });
    assert.equal(headRes.status, 200);
  } finally {
    await handle.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("IRC web UI uses relative asset/API paths and includes SSE polling fallback", () => {
  const html = fs.readFileSync(path.join(REPO_ROOT, "web", "public", "index.html"), "utf8");
  const appJs = fs.readFileSync(path.join(REPO_ROOT, "web", "public", "app.js"), "utf8");
  assert.ok(html.includes('href="./styles.css"'));
  assert.ok(html.includes('src="./app.js"'));
  assert.ok(!html.includes('href="/styles.css"'));
  assert.ok(!html.includes('src="/app.js"'));
  assert.ok(!appJs.includes('"/api/'), "app.js must not contain root-absolute /api/ paths");
  assert.ok(appJs.includes('new EventSource("./api/events")'));
  assert.ok(appJs.includes("startPollingFallback"));
});

test("install.sh, install.ps1, uninstall.sh exist and wizard provides manualInstructions + installScriptUrl", () => {
  assert.ok(fs.existsSync(path.join(REPO_ROOT, "scripts", "install.sh")));
  assert.ok(fs.existsSync(path.join(REPO_ROOT, "scripts", "install.ps1")));
  assert.ok(fs.existsSync(path.join(REPO_ROOT, "scripts", "uninstall.sh")));

  const termux = generateIrcWizardCompleteScript({ platform: "termux", label: "myhub" });
  assert.ok(Array.isArray(termux.manualInstructions) && termux.manualInstructions.length >= 4);
  assert.ok(termux.manualInstructions.some((l) => l.includes("nano install.sh")));
  assert.equal(termux.installScriptUrl, "https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-irc/main/scripts/install.sh");
});
