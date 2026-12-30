import { createIrcServer } from "./server.js";

/**
 * Embeddable in-process DNIS IRC daemon entry point.
 * Never calls process.exit(); supports configurable dataDir, port, host, label,
 * routerUrl, registerWithRouter, keysDir, and logger injection.
 */
export async function startEmbeddedIrcDaemon(options = {}) {
  const port = options.port ?? 17780;
  const host = options.host ?? "127.0.0.1";
  const label = options.label ?? "elysium-hub";
  const srv = createIrcServer({
    host,
    port,
    label,
    stateDir: options.dataDir ?? options.stateDir,
    keysDir: options.keysDir,
    routerUrl: options.routerUrl,
    registerWithRouter: options.registerWithRouter,
    routerRetryMs: options.routerRetryMs,
    binaryPath: options.binaryPath
  });
  const url = await srv.start();
  options.logger?.info?.(`[dnis-irc] Embedded IRC daemon listening on ${url}`);
  return {
    server: srv,
    url,
    routerStatus: srv.routerStatus,
    async stop() {
      await srv.stop();
      options.logger?.info?.("[dnis-irc] Embedded IRC daemon stopped.");
    }
  };
}

export { createIrcServer };
export { parseElysiumAddress, deriveUnifiedIrcHostId, sanitizeUrl } from "./sanitize.js";
