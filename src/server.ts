import { resolveInstructions } from "./mcp/instructions.js";
import { serve } from "@hono/node-server";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { Hono, type Context } from "hono";
import { cors } from "hono/cors";
import type { ServerType } from "@hono/node-server";
import { buildPrincipal, type Principal } from "./auth/principal.js";
import type { AuthResult, Authenticator } from "./auth/types.js";
import { AuthError } from "./auth/types.js";
import { getBackendConfigs, type BackendConfig, type LevitateConfig } from "./config.js";
import type { Logger } from "./logging.js";
import type { StdioMcpBackend } from "./mcp/backend.js";
import { handleMcpRequest } from "./mcp/proxy.js";
import type { OAuthAuthorizationServer } from "./oauth/as/routes.js";

const LEVITATE_ICON_PATH = "/assets/levitate-icon-64.png";
const LEVITATE_ICON_FILES = [
  new URL("../assets/levitate-icon-64.png", import.meta.url),
  new URL("../../assets/levitate-icon-64.png", import.meta.url),
];

export interface AppContext {
  config: LevitateConfig;
  localListener?: boolean;
  authenticator: Authenticator;
  backend?: StdioMcpBackend;
  instructions?: string;
  backends?: BackendRuntime[];
  logger: Logger;
  oauthAuthorizationServer?: OAuthAuthorizationServer;
}

export interface BackendRuntime {
  config: BackendConfig;
  backend: StdioMcpBackend;
  instructions?: string;
  /** Set when the backend could not be started; see startBackends. */
  startupError?: string;
}

type AppEnv = {
  Variables: {
    requestId: string;
  };
};

export function createApp(context: AppContext): Hono<AppEnv> {
  const app = new Hono<AppEnv>();
  const backends = context.backends ?? [{
    config: getBackendConfigs(context.config)[0],
    backend: context.backend!,
    instructions: context.instructions,
  }];
  const allowedOrigins = context.config.server.cors?.allowed_origins;

  app.use("*", cors({
    origin: allowedOrigins
      ? (origin) => allowedOrigins.includes(origin) ? origin : undefined
      : "*",
    allowMethods: ["GET", "POST", "DELETE", "OPTIONS"],
    allowHeaders: [
      "Authorization",
      "Content-Type",
      "mcp-session-id",
      "Last-Event-ID",
      "mcp-protocol-version",
    ],
    exposeHeaders: ["mcp-session-id", "mcp-protocol-version", "WWW-Authenticate"],
  }));

  app.use("*", async (c, next) => {
    const supplied = c.req.header("x-request-id");
    const requestId = supplied && /^[A-Za-z0-9._:-]{1,128}$/.test(supplied)
      ? supplied
      : randomUUID();
    c.set("requestId", requestId);
    c.header("x-request-id", requestId);
    await next();
  });

  app.get("/health", (c) => c.json({
    status: "ok",
    name: context.config.server.name,
  }));

  app.get("/ready", (c) => {
    // A failed backend is reported as such, but not why: this route is
    // unauthenticated and the reason can name local paths. It is in the log.
    const states = backends.map(({ config, backend, startupError }) => ({
      id: config.id,
      name: config.name,
      path: config.mcp_path,
      ready: !startupError && (config.idle_timeout_seconds ? backend.available() : backend.isReady?.() ?? true),
      ...(startupError ? { failed: true } : {}),
    }));
    const ready = states.every((state) => state.ready);
    return c.json({
      status: ready ? "ready" : "not_ready",
      name: context.config.server.name,
      backends: states,
    }, ready ? 200 : 503);
  });

  app.get(LEVITATE_ICON_PATH, async (c) => {
    for (const iconUrl of LEVITATE_ICON_FILES) {
      try {
        return c.body(await readFile(iconUrl), 200, {
          "cache-control": "public, max-age=3600",
          "content-type": "image/png",
        });
      } catch {
        // Try source and compiled module layouts before returning 404.
      }
    }
    return c.notFound();
  });

  if (context.config.oauth.resource.enabled) {
    const serveProtectedResourceMetadata = (c: Context<AppEnv>) => {
      const resource = context.config.oauth.resource;
      return c.json({
        resource: resource.resource,
        authorization_servers: resource.authorization_servers,
        bearer_methods_supported: ["header"],
        scopes_supported: resource.scopes_supported,
      });
    };
    app.get("/.well-known/oauth-protected-resource", serveProtectedResourceMetadata);
    for (const pathScopedRoute of getPathScopedResourceMetadataPaths(context.config, backends)) {
      if (pathScopedRoute !== "/.well-known/oauth-protected-resource") {
        app.get(pathScopedRoute, serveProtectedResourceMetadata);
      }
    }
  }

  context.oauthAuthorizationServer?.registerRoutes(app);

  for (const runtime of backends) app.all(runtime.config.mcp_path, async (c) => {
    if (c.req.method === "OPTIONS") return c.body(null, 204);

    const signal = c.req.raw.signal;
    let auth: AuthResult;
    try {
      auth = await context.authenticator.authenticate(c.req.raw);
    } catch (error) {
      const message = error instanceof Error ? error.message : "auth failed";
      context.logger.warn("auth failed", {
        message,
        requestId: c.get("requestId"),
      });
      const resourceMetadataUrl = getResourceMetadataUrl(
        context.config,
        runtime.config.mcp_path,
      );
      if (resourceMetadataUrl) {
        c.header("WWW-Authenticate", `Bearer resource_metadata="${resourceMetadataUrl}"`);
      }
      if (error instanceof AuthError) {
        return c.json({ error: "auth failed" }, error.status);
      }
      return c.json({ error: "auth failed" }, 401);
    }

    // Checked after authentication so an unauthenticated caller gets the same
    // challenge from every backend path, failed or not.
    if (runtime.startupError) {
      context.logger.warn("request to failed backend", {
        requestId: c.get("requestId"),
        backend: runtime.config.id,
      });
      return c.json({ error: "backend unavailable" }, 503);
    }

    context.logger.info("remote mcp request", {
      listener: context.localListener ? "local" : "public",
      method: c.req.method,
      requestId: c.get("requestId"),
      backend: runtime.config.id,
    });
    const lazy = runtime.config.idle_timeout_seconds;
    let backend = runtime.backend;
    if (lazy && c.req.method === "POST") {
      try {
        backend = await runtime.backend.acquire();
      } catch (error) {
        context.logger.error("backend unavailable", { backend: runtime.config.id, error: String(error) });
        return c.json({ error: "backend unavailable" }, 503);
      }
    }
    // A cancelled JSON batch may never produce an SDK response.
    let leased = backend !== runtime.backend;
    const release = () => {
      if (!leased) return;
      leased = false;
      runtime.backend.release();
    };
    if (leased) signal.addEventListener("abort", release, { once: true });
    try {
      if (signal.aborted) return new Response(null, { status: 499 });
      return await handleMcpRequest(c.req.raw, {
        serverName: runtime.config.name,
        serverIconUrl: getServerIconUrl(context.config, c.req.url),
        instructions: lazy
          ? resolveInstructions(runtime.config, runtime.instructions, backend, context.logger)
          : runtime.instructions,
        backend: leased ? {
          listTools: () => runtime.backend.forward(backend, () => backend.listTools()),
          callTool: (params, principal) => {
            signal.throwIfAborted();
            return runtime.backend.forward(backend, () => backend.callTool(params, principal));
          },
        } : backend,
        policy: runtime.config.tools,
        principal: resolvePrincipal(runtime.config, auth, context.logger, c.get("requestId")),
        logger: context.logger,
      });
    } finally {
      signal.removeEventListener("abort", release);
      release();
    }
  });

  app.notFound((c) => c.json({ error: "not found" }, 404));

  return app;
}

export function startHttpServer(context: AppContext): ServerType {
  const app = createApp(context);
  const { host, port } = context.config.server;

  context.logger.info("http server starting", {
    host,
    port,
    endpoints: getBackendConfigs(context.config).map((backend) => backend.mcp_path),
  });

  return serve({
    fetch: app.fetch,
    hostname: host,
    port,
  });
}

function getServerIconUrl(config: LevitateConfig, requestUrl: string): string {
  const configuredResource = config.oauth.resource.resource;
  const origin = configuredResource
    ? new URL(configuredResource).origin
    : new URL(requestUrl).origin;
  return new URL(LEVITATE_ICON_PATH, origin).toString();
}

function getResourceMetadataUrl(
  config: LevitateConfig,
  backendPath: string,
): string | undefined {
  const resource = config.oauth.resource;
  if (!resource.enabled || !resource.resource) return undefined;
  if (resource.metadata_url) return resource.metadata_url;
  const url = new URL(resource.resource);
  const protectedPath = resource.mode === "gateway"
    ? backendPath
    : url.pathname;
  url.pathname = getPathScopedResourceMetadataPath(protectedPath);
  url.search = "";
  url.hash = "";
  return url.toString();
}

function getPathScopedResourceMetadataPaths(
  config: LevitateConfig,
  backends: BackendRuntime[],
): string[] {
  const resourceUrl = config.oauth.resource.resource;
  if (!resourceUrl) return ["/.well-known/oauth-protected-resource"];
  const protectedPaths = config.oauth.resource.mode === "gateway"
    ? backends.map((runtime) => runtime.config.mcp_path)
    : [new URL(resourceUrl).pathname];
  return [...new Set(protectedPaths.map(getPathScopedResourceMetadataPath))];
}

function getPathScopedResourceMetadataPath(protectedPath: string): string {
  return protectedPath === "/"
    ? "/.well-known/oauth-protected-resource"
    : `/.well-known/oauth-protected-resource${protectedPath}`;
}

/**
 * Builds the principal for one request, for a backend that opted in.
 *
 * A backend that did not opt in never reaches buildPrincipal, so its requests
 * are byte-identical to what they were before propagation existed.
 *
 * Returning undefined here does not mean the call proceeds without a
 * principal. For a backend that opted in, StdioMcpBackend.callTool refuses the
 * call outright and never invokes the backend — that check is the enforcement
 * point and must not be removed on the strength of anything decided here. This
 * function only resolves the principal and records why one could not be built;
 * the refusal reason is logged here because this is where it is known.
 */
function resolvePrincipal(
  backendConfig: BackendConfig,
  auth: AuthResult,
  logger: Logger,
  requestId: string,
): Principal | undefined {
  if (!backendConfig.principal.enabled) return undefined;

  const result = buildPrincipal(auth);
  if (!result.principal) {
    logger.warn("principal not asserted", {
      backend: backendConfig.id,
      requestId,
      reason: result.refusal,
    });
    return undefined;
  }
  return result.principal;
}
