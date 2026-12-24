import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";
import {
  generateAllIrcWizardCompleteScripts,
  generateIrcWizardCompleteScript,
  IRC_WIZARD_PLATFORMS
} from "../src/wizard-script.js";

const params = {
  label: "Citadel Hub",
  hostAddress: "elysium-irc://citadelhub.9WzDXwBbmkg8ZTbQx",
  port: 17781,
  rootCertPem: "-----BEGIN CERTIFICATE-----\nMIIBrootcert\n-----END CERTIFICATE-----",
  rootPrivateKeyPem: "-----BEGIN PRIVATE KEY-----\nMIIBrootkey\n-----END PRIVATE KEY-----",
  autoRecovery: true
};

test("IRC wizard generator supports exactly the five target platforms", () => {
  assert.deepEqual([...IRC_WIZARD_PLATFORMS], ["termux", "ish", "macos", "windows-ps", "windows-wsl"]);
  const all = generateAllIrcWizardCompleteScripts(params);
  assert.deepEqual(Object.keys(all).sort(), [...IRC_WIZARD_PLATFORMS].sort());
  assert.throws(() => generateIrcWizardCompleteScript({ ...params, platform: "plan9" }), /Unsupported/);
});

for (const platform of ["termux", "ish", "macos", "windows-ps", "windows-wsl"]) {
  test("IRC wizard complete script for " + platform + " sets up an isolated IRC container", () => {
    const r = generateIrcWizardCompleteScript({ ...params, platform });
    const s = r.script;
    assert.equal(r.label, "citadel-hub");
    assert.equal(r.port, 17781);
    assert.equal(r.autoRecovery, true);
    assert.ok(r.securityWarning.includes("Before copy-pasting, go offline; after pasting, clear clipboard cache"));
    assert.ok(s.includes("Before copy-pasting, go offline; after pasting, clear clipboard cache"));
    assert.ok(s.includes("isolated IRC container earmarked exclusively for IRC chats"));
    assert.ok(s.includes(".elysiumx2-dnis-irc-container"));
    assert.ok(r.containerRoot.endsWith(".elysiumx2-dnis-irc-container" + (platform === "windows-ps" ? "\\" : "/") + "citadel-hub"));
    assert.ok(s.includes("https://github.com/mickpister/elysiumx2-dnis-irc.git"));
    assert.ok(s.includes("cargo build --release --manifest-path rust-core/Cargo.toml"));
    assert.ok(/\bgit\b/.test(s) && /node/.test(s) && /cargo|rust/.test(s));
    assert.ok(s.includes("MIIBrootcert") && s.includes("MIIBrootkey"));
    assert.ok(s.includes("host_root_private_key.pem"));
    assert.ok(s.includes("17781"));
    assert.ok(s.includes("127.0.0.1"));
    assert.ok(s.includes('DNIS_IRC_AUTO_RECOVERY') && s.includes('"1"'));
    assert.ok(s.includes("chat-snapshot.json"));
    assert.ok(s.includes(params.hostAddress));
    if (platform === "windows-ps") {
      assert.equal(r.scriptExtension, ".ps1");
      assert.ok(s.includes("icacls"));
      assert.ok(s.includes("Set-Clipboard"));
      assert.ok(s.includes("start-irc.ps1"));
    } else {
      assert.equal(r.scriptExtension, ".sh");
      assert.ok(s.startsWith("#!/usr/bin/env sh"));
      assert.ok(s.includes('chmod 600 "$KEYS_DIR/host_root_private_key.pem"'));
      assert.ok(s.includes('export DNIS_IRC_STATE_DIR="$CONTAINER_ROOT/data"'));
      assert.ok(s.includes("start-irc.sh"));
      execFileSync("sh", ["-n"], { input: s });
    }
    if (platform === "termux") assert.ok(s.includes("termux-clipboard-set"));
    if (platform === "ish") assert.ok(s.includes("apk add"));
    if (platform === "macos") assert.ok(s.includes("brew install"));
    if (platform === "windows-wsl") assert.ok(s.includes("apt-get install"));
    assert.equal(r.containerLayout.length, 7);
    assert.ok(r.containerLayout.some((e) => e.item === "busybox-root"));
    assert.ok(s.includes("busybox-root"));
  });
}

test("IRC wizard defaults: port 17780, Auto-Recovery OFF, generated identity when no keys supplied", () => {
  const r = generateIrcWizardCompleteScript({ platform: "macos", label: "solo" });
  assert.equal(r.port, 17780);
  assert.equal(r.autoRecovery, false);
  assert.ok(r.script.includes('DNIS_IRC_AUTO_RECOVERY="0"'));
  assert.ok(r.script.includes("generates its own Ed25519 root key"));
  assert.throws(() => generateIrcWizardCompleteScript({ platform: "macos", rootPrivateKeyPem: "not pem" }), /PEM/);
  assert.throws(() => generateIrcWizardCompleteScript({ platform: "macos", hostAddress: "https://evil" }), /hostAddress/);
});
