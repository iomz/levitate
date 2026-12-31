import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { parse } from "smol-toml";
import { z } from "zod";

const BearerAuthSchema = z.object({
    mode: z.literal("bearer"),
    token: z.string().min(1).optional(),
    token_env: z.string().min(1).optional(),
  });

const McpPathSchema = z.string().min(1).refine(
  (value) => value.startsWith("/"),
  "server.mcp_path must start with /",
);

const CorsOriginSchema = z.string().url().refine((value) => {
  const url = new URL(value);
  return (
    (url.protocol === "http:" || url.protocol === "https:") &&
    value === url.origin
  );
}, "server.cors.allowed_origins must contain HTTP(S) origins without paths");

const HttpsUrlSchema = z.string().url().refine(
  (value) => new URL(value).protocol === "https:",
  "OIDC URLs must use https",
);

const OAuthResourceUrlSchema = HttpsUrlSchema.refine((value) => {
  const url = new URL(value);
  return (
    !url.search &&
    !url.hash &&
    /^\/(?:[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*\/?)?$/.test(url.pathname)
  );
}, "oauth.resource.resource must use literal URL-safe path segments without query or fragment");

const CimdClientIdPrefixSchema = HttpsUrlSchema.refine((value) => {
  const url = new URL(value);
  return !url.username && !url.password && !url.search && !url.hash;
}, "oauth.as.cimd.allowed_client_id_prefixes must not contain credentials, query strings, or fragments");

const OAuthResourceSchema = z.object({
  enabled: z.boolean().default(false),
  mode: z.enum(["service", "gateway"]).default("service"),
  resource: OAuthResourceUrlSchema.optional(),
  authorization_servers: z.array(HttpsUrlSchema).default([]),
  scopes_supported: z.array(z.string().min(1)).default([]),
  metadata_url: HttpsUrlSchema.optional(),
}).superRefine((value, context) => {
  if (!value.enabled) return;

  if (!value.resource) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.resource.resource is required when oauth.resource.enabled is true",
      path: ["resource"],
    });
  }

  if (!value.authorization_servers.length) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.resource.authorization_servers must be non-empty when oauth.resource.enabled is true",
      path: ["authorization_servers"],
    });
  }

  if (value.mode === "gateway" && value.resource) {
    const resourceUrl = new URL(value.resource);
    if (value.resource !== resourceUrl.origin) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "oauth.resource.resource must be an origin without a path in gateway mode",
        path: ["resource"],
      });
    }
  }

  if (value.mode === "gateway" && value.metadata_url) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.resource.metadata_url cannot override per-backend metadata URLs in gateway mode",
      path: ["metadata_url"],
    });
  }
});

const OAuthAuthorizationServerSchema = z.object({
  enabled: z.boolean().default(false),
  issuer: HttpsUrlSchema.optional(),
  subject: z.string().min(1).optional(),
  approval: z.enum(["auto", "manual"]).default("auto"),
  approval_secret_env: z.string().min(1).optional(),
  dcr: z.object({
    enabled: z.boolean().default(false),
  }).default({ enabled: false }),
  cimd: z.object({
    enabled: z.boolean().default(false),
    allowed_client_id_prefixes: z.array(CimdClientIdPrefixSchema).default([]),
  }).default({ enabled: false, allowed_client_id_prefixes: [] }),
  rate_limits: z.object({
    window_seconds: z.coerce.number().int().positive().default(60),
    registration: z.coerce.number().int().positive().default(10),
    authorization: z.coerce.number().int().positive().default(30),
    token: z.coerce.number().int().positive().default(60),
    approval: z.coerce.number().int().positive().default(10),
  }).optional(),
  allowed_redirect_uri_prefixes: z.array(HttpsUrlSchema).default([]),
  scopes_supported: z.array(z.string().min(1)).default([]),
  default_scopes: z.array(z.string().min(1)).default([]),
  access_token_ttl_seconds: z.coerce.number().int().positive().default(3600),
  refresh_token_ttl_seconds: z.coerce.number().int().positive().default(2_592_000),
  authorization_code_ttl_seconds: z.coerce.number().int().positive().default(300),
  client_store_file: z.string().min(1).optional(),
  refresh_token_store_file: z.string().min(1).optional(),
  keys: z.object({
    private_key_file: z.string().min(1).optional(),
    key_id: z.string().min(1).optional(),
  }).default({}),
}).superRefine((value, context) => {
  if (!value.enabled) return;

  if (!value.issuer) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.as.issuer is required when oauth.as.enabled is true",
      path: ["issuer"],
    });
  }

  if (!value.subject) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.as.subject is required when oauth.as.enabled is true",
      path: ["subject"],
    });
  }

  if (value.approval === "manual" && !value.approval_secret_env) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.as.approval_secret_env is required when oauth.as.approval is manual",
      path: ["approval_secret_env"],
    });
  }

  if (!value.allowed_redirect_uri_prefixes.length) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.as.allowed_redirect_uri_prefixes must be non-empty when oauth.as.enabled is true",
      path: ["allowed_redirect_uri_prefixes"],
    });
  }

  if (!value.scopes_supported.length) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.as.scopes_supported must be non-empty when oauth.as.enabled is true",
      path: ["scopes_supported"],
    });
  }

  if (!value.default_scopes.length) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.as.default_scopes must be non-empty when oauth.as.enabled is true",
      path: ["default_scopes"],
    });
  }

  if (value.cimd.enabled && !value.cimd.allowed_client_id_prefixes.length) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.as.cimd.allowed_client_id_prefixes must be non-empty when oauth.as.cimd.enabled is true",
      path: ["cimd", "allowed_client_id_prefixes"],
    });
  }

  const unsupportedDefaultScopes = value.default_scopes.filter((scope) => !value.scopes_supported.includes(scope));
  if (unsupportedDefaultScopes.length) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.as.default_scopes must be a subset of oauth.as.scopes_supported",
      path: ["default_scopes"],
    });
  }

  if (!value.client_store_file) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.as.client_store_file is required when oauth.as.enabled is true",
      path: ["client_store_file"],
    });
  }

  if (!value.keys.private_key_file) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.as.keys.private_key_file is required when oauth.as.enabled is true",
      path: ["keys", "private_key_file"],
    });
  }

  if (!value.keys.key_id) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.as.keys.key_id is required when oauth.as.enabled is true",
      path: ["keys", "key_id"],
    });
  }
});

const AuthSchema = z.union([
  BearerAuthSchema,
  z.object({
    mode: z.literal("oidc"),
    issuer: HttpsUrlSchema,
    audience: z.string().min(1),
    jwks_uri: HttpsUrlSchema.optional(),
    allowed_subjects: z.array(z.string().min(1)).default([]),
    allowed_emails: z.array(z.string().email()).default([]),
  }),
  z.object({
    mode: z.literal("levitate"),
  }),
]).superRefine((value, context) => {
  if (value.mode === "bearer" && !value.token && !value.token_env) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "auth.token or auth.token_env is required for bearer auth",
      path: ["token_env"],
    });
  }
});

const StdioSchema = z.object({
  command: z.string().min(1),
  args: z.array(z.string()).default([]),
  cwd: z.string().min(1).optional(),
});

const InstructionsSchema = z.object({
  text: z.string().optional(),
  file: z.string().min(1).optional(),
  passthrough: z.boolean().default(true),
}).default({ passthrough: true });

const PrincipalSchema = z.object({
  enabled: z.boolean().default(false),
}).default({ enabled: false });

const ToolsSchema = z.object({
  allow: z.array(z.string().min(1)).optional(),
  deny: z.array(z.string().min(1)).default([]),
}).default({ deny: [] });

const NamedBackendSchema = z.object({
  idle_timeout_seconds: z.number().int().positive().max(2147483).optional(),
  name: z.string().min(1).optional(),
  mcp_path: McpPathSchema,
  stdio: StdioSchema,
  env: z.record(z.string()).default({}),
  instructions: InstructionsSchema,
  tools: ToolsSchema,
  principal: PrincipalSchema,
});

const ConfigSchema = z.object({
  local: z.object({
    host: z.enum(["127.0.0.1", "0.0.0.0"]).default("127.0.0.1"),
    port: z.number().int().positive().max(65535),
    token_env: z.string().min(1),
    backends: z.array(z.string().min(1)).min(1),
  }).strict().optional(),
  server: z.object({
    name: z.string().min(1),
    host: z.string().min(1).default("127.0.0.1"),
    port: z.coerce.number().int().positive().max(65535).default(8787),
    log_level: z.enum(["debug", "info", "warn", "error"]).default("info"),
    mcp_path: McpPathSchema.default("/mcp"),
    cors: z.object({
      allowed_origins: z.array(CorsOriginSchema).min(1),
    }).optional(),
  }),
  stdio: StdioSchema.optional(),
  backends: z.record(NamedBackendSchema).optional(),
  // These four configure the legacy top-level [stdio] backend only. They are
  // left optional here, with defaults applied after validation, so validation
  // can tell a block the operator wrote from one that was never there.
  env: z.record(z.string()).optional(),
  instructions: InstructionsSchema.optional(),
  principal: PrincipalSchema.optional(),
  auth: AuthSchema,
  oauth: z.object({
    resource: OAuthResourceSchema.default({ enabled: false }),
    as: OAuthAuthorizationServerSchema.default({ enabled: false }),
  }).default({ resource: { enabled: false }, as: { enabled: false } }),
  tools: ToolsSchema.optional(),
}).superRefine((value, context) => {
  if (value.local) {
    if (value.local.port === value.server.port) {
      context.addIssue({ code: "custom", message: "local port must be distinct" });
    }
    for (const id of value.local.backends) {
      if (!Object.hasOwn(value.backends ?? {}, id) || value.backends?.[id].principal.enabled) {
        context.addIssue({ code: "custom", message: "local requires named backends without principal propagation" });
      }
    }
  }
  const backendEntries = Object.entries(value.backends ?? {});
  // Named backends read only their own blocks, so a top-level one would be
  // parsed and then silently ignored. For principal that leaves an operator
  // believing an identity reaches a backend when none does; the others are
  // rejected too, so one rule covers every block that cannot take effect.
  if (value.backends !== undefined) {
    for (const block of LEGACY_BACKEND_BLOCKS) {
      if (value[block] === undefined) continue;
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message:
          `top-level ${block} has no effect with named backends; ` +
          `configure backends.<name>.${block} instead`,
        path: [block],
      });
    }
  }
  if (!value.stdio && !backendEntries.length) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: "stdio or backends must configure at least one backend", path: ["backends"] });
  }
  if (value.stdio && value.backends !== undefined) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: "stdio and backends cannot be configured together", path: ["backends"] });
  }
  const paths = backendEntries.map(([, backend]) => backend.mcp_path);
  if (new Set(paths).size !== paths.length) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: "backend mcp_path values must be unique", path: ["backends"] });
  }
  for (const path of paths) {
    if (isReservedMcpPath(path)) {
      context.addIssue({ code: z.ZodIssueCode.custom, message: `backend mcp_path is reserved: ${path}`, path: ["backends"] });
    }
  }
  if (value.stdio) {
    const path = value.server.mcp_path;
    if (isReservedMcpPath(path)) {
      context.addIssue({ code: z.ZodIssueCode.custom, message: `backend mcp_path is reserved: ${path}`, path: ["server", "mcp_path"] });
    }
  }
  if (
    backendEntries.length > 1 &&
    value.oauth.resource.enabled &&
    value.oauth.resource.mode !== "gateway"
  ) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.resource.mode must be gateway when OAuth metadata protects multiple named backends",
      path: ["oauth", "resource", "mode"],
    });
  }
  if (
    backendEntries.length > 1 &&
    value.auth.mode === "levitate" &&
    (!value.oauth.resource.enabled || value.oauth.resource.mode !== "gateway")
  ) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "auth.mode levitate requires enabled gateway OAuth resource mode with multiple named backends",
      path: ["auth", "mode"],
    });
  }
  // bearer authentication resolves no person: its subject is the placeholder
  // "bearer-token". Refusing here means a deployment cannot quietly ship a
  // fabricated identity to a backend that is about to act on it.
  const principalBackends = backendEntries
    .filter(([, backend]) => backend.principal.enabled)
    .map(([id]) => id);
  if (value.stdio && value.principal?.enabled) principalBackends.push("stdio");
  if (value.auth.mode === "bearer" && principalBackends.length) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message:
        "principal.enabled requires auth.mode oidc or levitate; bearer authentication identifies no principal " +
        `(enabled for: ${principalBackends.join(", ")})`,
      path: ["auth", "mode"],
    });
  }

  if (value.auth.mode === "levitate" && !value.oauth.as.enabled) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.as.enabled is required when auth.mode is levitate",
      path: ["auth", "mode"],
    });
  }

  if (value.auth.mode === "levitate" && !value.oauth.resource.resource) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "oauth.resource.resource is required when auth.mode is levitate",
      path: ["oauth", "resource", "resource"],
    });
  }

  if (value.oauth.resource.enabled && value.oauth.as.enabled) {
    const issuer = value.oauth.as.issuer;
    if (issuer && !value.oauth.resource.authorization_servers.includes(issuer)) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "oauth.resource.authorization_servers must include oauth.as.issuer when both are enabled",
        path: ["oauth", "resource", "authorization_servers"],
      });
    }
  }
}).transform((value) => ({
  ...value,
  env: value.env ?? {},
  instructions: value.instructions ?? InstructionsSchema.parse(undefined),
  principal: value.principal ?? PrincipalSchema.parse(undefined),
  tools: value.tools ?? ToolsSchema.parse(undefined),
}));

const LEGACY_BACKEND_BLOCKS = ["env", "instructions", "principal", "tools"] as const;

function isReservedMcpPath(path: string): boolean {
  return ["/health", "/ready"].includes(path) ||
    path.startsWith("/assets") ||
    path.startsWith("/oauth") ||
    path.startsWith("/.well-known");
}

export type LevitateConfig = z.infer<typeof ConfigSchema>;
export type AuthConfig = LevitateConfig["auth"];
export interface BackendConfig {
  id: string;
  name: string;
  mcp_path: string;
  idle_timeout_seconds?: number;
  stdio: z.infer<typeof StdioSchema>;
  env: Record<string, string>;
  instructions: z.infer<typeof InstructionsSchema>;
  tools: z.infer<typeof ToolsSchema>;
  principal: z.infer<typeof PrincipalSchema>;
}

export function getBackendConfigs(config: LevitateConfig): BackendConfig[] {
  if (config.backends) {
    return Object.entries(config.backends).map(([id, backend]) => ({
      id,
      name: backend.name ?? id,
      mcp_path: backend.mcp_path,
      idle_timeout_seconds: backend.idle_timeout_seconds,
      stdio: backend.stdio,
      env: backend.env,
      instructions: backend.instructions,
      tools: backend.tools,
      principal: backend.principal,
    }));
  }
  if (!config.stdio) throw new Error("stdio backend configuration missing");
  return [{ id: "default", name: config.server.name, mcp_path: config.server.mcp_path, stdio: config.stdio, env: config.env, instructions: config.instructions, tools: config.tools, principal: config.principal }];
}

export function parseConfigText(text: string): LevitateConfig {
  return ConfigSchema.parse(parse(text));
}

export async function loadConfig(path: string): Promise<LevitateConfig> {
  const configPath = resolve(path);
  const text = await readFile(configPath, "utf8");
  return parseConfigText(text);
}

export function resolveBearerToken(auth: AuthConfig): string {
  if (auth.mode !== "bearer") {
    throw new Error(`auth mode ${auth.mode} is not implemented yet`);
  }

  if (auth.token) return auth.token;

  const token = process.env[auth.token_env ?? ""];
  if (!token) {
    throw new Error(`missing bearer token env ${auth.token_env}`);
  }
  return token;
}

export function getConfigPath(argv = process.argv, env = process.env): string {
  const configFlagIndex = argv.findIndex((arg) => arg === "--config" || arg === "-c");
  if (configFlagIndex >= 0 && argv[configFlagIndex + 1]) {
    return argv[configFlagIndex + 1];
  }

  if (env.LEVITATE_CONFIG) return env.LEVITATE_CONFIG;
  return "config/fake-stdio.toml";
}
