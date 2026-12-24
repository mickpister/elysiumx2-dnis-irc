#!/usr/bin/env node
import path from "node:path";
import { createIrcServer } from "./server.js";

const host = process.env.HOST || "127.0.0.1";
const port = Number(process.env.PORT || 17780);
const label = process.env.DNIS_IRC_LABEL || undefined;
const stateDir = process.env.DNIS_IRC_STATE_DIR || path.resolve(process.cwd(), ".dnis-irc-state");

const instance = createIrcServer({ host, port, label, stateDir });
const url = await instance.start();
const identity = await instance.bridge.call("get_identity");

console.log("==============================================================");
console.log("  ElysiumX² DNIS IRC Chat — Sovereign Sole-Host IRC Server");
console.log("==============================================================");
console.log("  Public DNIS Address : " + identity.certificate.address);
console.log("  Root Cert SHA3-256  : " + identity.certificate.cert_fingerprint_sha3_256);
console.log("  Sole Host Admin     : " + identity.host_nick + " (NO subordinate admins allowed)");
console.log("  Local Web UI        : " + url);
console.log("  Host Auth           : root-certificate challenge-response (GET /api/host/challenge + Ed25519 signature)");
console.log("==============================================================");

const shutdown = async () => {
  await instance.stop();
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
