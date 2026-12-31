import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import type { StdioMcpBackend } from "./backend.js";
import type { Principal } from "../auth/principal.js";
import { deniedReason, filterTools, type ToolPolicy } from "./policy.js";
import type { Logger } from "../logging.js";
import { LEVITATE_VERSION } from "../version.js";

export interface ProxyOptions {
  serverName: string;
  serverIconUrl?: string;
  instructions?: string;
  backend: Pick<StdioMcpBackend, "listTools" | "callTool">;
  policy: ToolPolicy;
  /**
   * Present only when this backend opted into propagation and a principal
   * could be asserted. tools/list is deliberately left unaugmented, so this
   * reaches the backend on tools/call alone.
   */
  principal?: Principal;
  logger: Logger;
}

export async function handleMcpRequest(
  request: Request,
  options: ProxyOptions,
): Promise<Response> {
  const transport = new WebStandardStreamableHTTPServerTransport({
    enableJsonResponse: true,
  });
  const server = createProxyServer(options);
  await server.connect(transport);
  return transport.handleRequest(request);
}

export function createProxyServer(options: ProxyOptions): Server {
  let advertisedToolNames: Set<string> | undefined;

  const server = new Server(
    {
      name: options.serverName,
      title: `Levitate / ${options.serverName}`,
      version: LEVITATE_VERSION,
      description: "MCP endpoint exposed through Levitate.",
      websiteUrl: "https://github.com/iomz/levitate",
      icons: options.serverIconUrl
        ? [{
            src: options.serverIconUrl,
            mimeType: "image/png",
            sizes: ["64x64"],
          }]
        : undefined,
    },
    {
      capabilities: { tools: {} },
      instructions: options.instructions,
    },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const result = await options.backend.listTools();
    advertisedToolNames = new Set(result.tools.map((tool) => tool.name));
    const tools = filterTools(result.tools, options.policy);
    options.logger.info("tools listed", {
      backendTools: result.tools.length,
      advertisedTools: tools.length,
    });
    return { ...result, tools };
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    advertisedToolNames ??= new Set(
      (await options.backend.listTools()).tools.map((tool) => tool.name),
    );
    const name = normalizeToolName(
      request.params.name,
      options.serverName,
      advertisedToolNames,
    );
    const reason = deniedReason(name, options.policy);
    if (reason) {
      options.logger.warn("tool call denied", {
        tool: request.params.name,
        ...(name !== request.params.name ? { resolvedTool: name } : {}),
        reason,
      });
      return {
        content: [
          {
            type: "text",
            text: `Levitate denied tool call: ${request.params.name} (${reason})`,
          },
        ],
        isError: true,
      };
    }

    options.logger.info("tool call allowed", {
      tool: request.params.name,
      ...(name !== request.params.name ? { resolvedTool: name } : {}),
    });
    return options.backend.callTool(
      name === request.params.name ? request.params : { ...request.params, name },
      options.principal,
    );
  });

  return server;
}

/** Accept host-added backend namespace while keeping backend tool names unchanged. */
function normalizeToolName(
  name: string,
  serverName: string,
  advertisedToolNames: ReadonlySet<string>,
): string {
  if (advertisedToolNames.has(name)) return name;
  const prefix = `${serverName}.`;
  if (!name.startsWith(prefix)) return name;
  const unprefixed = name.slice(prefix.length);
  return advertisedToolNames.has(unprefixed) ? unprefixed : name;
}
