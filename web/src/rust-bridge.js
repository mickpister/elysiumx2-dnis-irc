import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");

export function resolveRustBinary(explicitPath) {
  const candidates = [
    explicitPath,
    process.env.DNIS_IRC_CORE_BIN,
    path.join(REPO_ROOT, "rust-core", "target", "release", "dnis-irc-core"),
    path.join(REPO_ROOT, "rust-core", "target", "debug", "dnis-irc-core"),
    path.join(REPO_ROOT, "rust-core", "target", "release", "dnis-irc-core.exe"),
    path.join(REPO_ROOT, "rust-core", "target", "debug", "dnis-irc-core.exe")
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    "Compiled Rust core binary 'dnis-irc-core' not found. Build it with: npm run build:rust"
  );
}

export class RustCoreError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "RustCoreError";
    this.code = code || "RUST_CORE_ERROR";
  }
}

export class RustCoreBridge {
  constructor(options = {}) {
    this.binPath = resolveRustBinary(options.binPath);
    // Only pass --label when explicitly configured so the container.json label can apply.
    this.label = options.label || null;
    this.stateDir = options.stateDir || null;
    this.keysDir = options.keysDir || process.env.DNIS_IRC_KEYS_DIR || null;
    this.proc = null;
    this.rl = null;
    this.nextId = 1;
    this.pending = new Map();
  }

  start() {
    if (this.proc) return;
    const args = ["--serve-rpc"];
    if (this.label) args.push("--label", this.label);
    if (this.stateDir) {
      args.push("--state-dir", this.stateDir);
    }
    if (this.keysDir) {
      args.push("--keys-dir", this.keysDir);
    }
    this.proc = spawn(this.binPath, args, {
      stdio: ["pipe", "pipe", "pipe"]
    });

    this.rl = readline.createInterface({ input: this.proc.stdout });
    this.rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let resp;
      try {
        resp = JSON.parse(trimmed);
      } catch {
        return;
      }
      const entry = this.pending.get(resp.id);
      if (!entry) return;
      this.pending.delete(resp.id);
      clearTimeout(entry.timer);
      if (resp.ok) {
        entry.resolve(resp.result);
      } else {
        const err = resp.error || { code: "UNKNOWN_ERROR", message: "RPC error" };
        entry.reject(new RustCoreError(err.code, err.message));
      }
    });

    // Forward Rust core diagnostics (identity conflicts, recovery warnings, panics) to Node stderr.
    // A core that refuses to start (e.g. ROOT_KEY_CONFLICT) exits before reading stdin;
    // swallow the resulting EPIPE so pending RPCs reject via the exit handler instead of crashing Node.
    this.proc.stdin.on("error", () => {});
    this.proc.stderr.on("data", (chunk) => {
      const text = chunk.toString("utf8").trimEnd();
      if (text) console.error("[dnis-irc-core] " + text);
    });
    this.proc.on("exit", (code, signal) => {
      if (code !== 0 && code !== null) {
        console.error("[dnis-irc-core] exited with code " + code);
      }
      const err = new RustCoreError(
        "RUST_CORE_EXITED",
        "Rust core exited unexpectedly (code=" + code + ", signal=" + signal + ")"
      );
      for (const [, entry] of this.pending) {
        clearTimeout(entry.timer);
        entry.reject(err);
      }
      this.pending.clear();
      this.proc = null;
    });
  }

  call(method, params = {}, timeoutMs = 10_000) {
    if (!this.proc) {
      this.start();
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new RustCoreError("RPC_TIMEOUT", "RPC method '" + method + "' timed out"));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      const payload = JSON.stringify({ id, method, params }) + "\n";
      this.proc.stdin.write(payload, (err) => {
        if (err) {
          this.pending.delete(id);
          clearTimeout(timer);
          reject(new RustCoreError("RPC_WRITE_ERROR", err.message));
        }
      });
    });
  }

  async close() {
    if (!this.proc) return;
    const p = this.proc;
    this.proc = null;
    if (this.rl) {
      this.rl.close();
      this.rl = null;
    }
    try {
      p.stdin.end();
    } catch {}
    await new Promise((resolve) => {
      const t = setTimeout(() => {
        try { p.kill("SIGKILL"); } catch {}
        resolve();
      }, 1500);
      p.once("exit", () => {
        clearTimeout(t);
        resolve();
      });
    });
  }
}
