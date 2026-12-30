#!/usr/bin/env node
import path from "node:path";
import { createIrcServer } from "./server.js";

let host = process.env.HOST || "127.0.0.1";
let port = Number(process.env.PORT || process.env.DNIS_IRC_PORT || 17780);
let label = process.env.DNIS_IRC_LABEL || undefined;
let stateDir = process.env.DNIS_IRC_DATA_DIR || process.env.DNIS_IRC_STATE_DIR || path.resolve(process.cwd(), ".dnis-irc-state");
let keysDir = process.env.DNIS_IRC_KEYS_DIR || undefined;
let routerUrl = process.env.DNIS_ROUTER_URL || "http://127.0.0.1:17777";
let registerWithRouter = process.env.DNIS_IRC_REGISTER_ROUTER !== "0";

const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  const next = argv[i + 1];
  if (a === "--host" && next) { host = next; i++; }
  else if (a === "--port" && next) { port = Number(next); i++; }
  else if (a === "--label" && next) { label = next; i++; }
  else if ((a === "--data-dir" || a === "--state-dir") && next) { stateDir = next; i++; }
  else if (a === "--keys-dir" && next) { keysDir = next; i++; }
  else if (a === "--router-url" && next) { routerUrl = next; i++; }
  else if (a === "--no-register-router") { registerWithRouter = false; }
}

const instance = createIrcServer({ host, port, label, stateDir, keysDir, routerUrl, registerWithRouter });
const url = await instance.start();
const identity = await instance.bridge.call("get_identity");

console.log("==============================================================");
console.log("  ElysiumX² DNIS IRC Chat — Sovereign Sole-Host IRC Server");
console.log("==============================================================");
console.log("  Public DNIS Address : " + identity.certificate.address);
console.log("  Root Cert SHA3-256  : " + identity.certificate.cert_fingerprint_sha3_256);
console.log("  Sole Host Admin     : " + identity.host_nick + " (NO subordinate admins allowed)");
console.log("  Local Web UI        : " + url);
console.log("  Health Endpoint     : " + url + "/health");
console.log("  DNIS Router URL     : " + routerUrl);
console.log("==============================================================");

const shutdown = async () => {
  await instance.stop();
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
