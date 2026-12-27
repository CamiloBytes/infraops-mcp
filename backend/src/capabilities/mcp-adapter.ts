import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CloudService, InfrastructureService } from "../services/index.js";
import { AccessError, ConnectorError, MissingEntityError, ValidationError } from "../services/index.js";
import type { User } from "../types/domain.js";
import { capabilities } from "./registry.js";

export function textResult(value: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }] };
}

export function toolError(error: unknown, fallback: string) {
  const displayable = error instanceof AccessError || error instanceof ConnectorError
    || error instanceof MissingEntityError || error instanceof ValidationError;
  return { ...textResult({ error: displayable ? error.message : fallback }), isError: true };
}

export interface McpCapabilityRuntime {
  user: User;
  infrastructure: InfrastructureService;
  cloud: CloudService;
}

export function registerMcpCapabilities(server: McpServer, runtime: McpCapabilityRuntime): void {
  for (const capability of capabilities) {
    server.registerTool(capability.name, {
      description: capability.description,
      inputSchema: capability.inputSchema,
    }, async (args, extra) => {
      try {
        return textResult(await capability.invoke(args as Record<string, unknown>, {
          ...runtime,
          requestId: extra.requestId ? String(extra.requestId) : undefined,
        }));
      } catch (error) {
        return toolError(error, capability.errorMessage);
      }
    });
  }
}
