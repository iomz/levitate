#!/usr/bin/env node
import { BearerAuthenticator } from "./auth/bearer.js";
import { createAuthenticator } from "./auth/index.js";
import { getBackendConfigs, getConfigPath, loadConfig } from "./config.js";
import { createLogger } from "./logging.js";
import { StdioMcpBackend } from "./mcp/backend.js";
import { startBackends } from "./mcp/startup.js";
import { runOAuthClientsCommand } from "./oauth/as/clients-cli.js";
import { runOAuthKeysCommand } from "./oauth/as/keys-cli.js";
import { loadAuthorizationServerKeys } from "./oauth/as/keys.js";
import { createOAuthAuthorizationServer } from "./oauth/as/routes.js";
import { startHttpServer } from "./server.js";

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const config = await loadConfig(getConfigPath());
  if (args[0] === "oauth" && args[1] === "clients") {
    await runOAuthClientsCommand(config, args.slice(2));
    return;
  }
  if (args[0] === "oauth" && args[1] === "keys") {
    await runOAuthKeysCommand(config, args.slice(2));
    return;
  }

  const logger = createLogger(config.server.log_level);
  const authorizationServerKeys = config.oauth.as.enabled
    ? await loadAuthorizationServerKeys(config)
    : undefined;
  const oauthAuthorizationServer = authorizationServerKeys
    ? createOAuthAuthorizationServer(config, authorizationServerKeys, logger)
    : undefined;

  const authenticator = createAuthenticator(config, authorizationServerKeys);
  const local = config.local;
  const token = local && process.env[local.token_env];
  if (local && !token?.trim()) throw new Error("missing local bearer token");
  const backendConfigs = getBackendConfigs(config);

  logger.info("levitate starting", {
    name: config.server.name,
    backends: backendConfigs.map(({ id, mcp_path }) => ({ id, path: mcp_path })),
  });

  // A backend that cannot start is isolated rather than fatal; this throws only
  // when none of them started, having already closed what it spawned.
  const backends = await startBackends(
    backendConfigs,
    (backendConfig) => new StdioMcpBackend(backendConfig, logger),
    logger,
  );

  const servers: ReturnType<typeof startHttpServer>[] = [];
  try {
    servers.push(startHttpServer({
      config,
      authenticator,
      backends,
      logger,
      oauthAuthorizationServer,
    }));
    if (local && token) {
      const selected = backends.filter(({ config }) => local.backends.includes(config.id));
      servers.push(startHttpServer({
        localListener: true,
        config: {
          ...config,
          server: { ...config.server, host: local.host, port: local.port },
          auth: { mode: "bearer", token_env: local.token_env },
          oauth: { resource: { ...config.oauth.resource, enabled: false }, as: { ...config.oauth.as, enabled: false } },
          backends: Object.fromEntries(selected.map(({ config: b }) => [b.id, config.backends![b.id]])),
        },
        authenticator: new BearerAuthenticator(token),
        backends: selected,
        logger,
      }));
    }
  } catch (error) {
    await Promise.allSettled(backends.map(({ backend }) => backend.close()));
    throw error;
  }
  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info("levitate stopping", { signal });
    const httpClosed = Promise.all(servers.map(server => new Promise<void>((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    })));
    const forceCloseTimer = setTimeout(() => {
      logger.warn("forcing remaining http connections closed", { signal });
      for (const server of servers) if ("closeAllConnections" in server) server.closeAllConnections();
    }, 1_000);
    forceCloseTimer.unref();
    try {
      await Promise.all([
        httpClosed,
        ...backends.map(({ backend }) => backend.close()),
      ]);
    } catch (error) {
      logger.warn("shutdown error", {
        error: error instanceof Error ? error.message : String(error),
      });
    } finally {
      clearTimeout(forceCloseTimer);
      oauthAuthorizationServer?.close();
      logger.info("levitate stopped", { signal });
      process.exit(0);
    }
  };

  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}

main().catch((error) => {
  process.stderr.write(`${JSON.stringify({
    time: new Date().toISOString(),
    level: "error",
    message: "levitate failed",
    error: error instanceof Error ? error.message : String(error),
  })}\n`);
  process.exit(1);
});
