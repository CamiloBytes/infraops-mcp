import type { NextFunction, Request, Response, Router } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import type { AuthenticationService, CloudService, InfrastructureService } from "../services/index.js";
import { requireMcpAuthentication, requireUser } from "../middleware/index.js";
import { registerMcpCapabilities } from "../capabilities/mcp-adapter.js";

export function registerMcpController(
  router: Router,
  authentication: AuthenticationService,
  infrastructure: InfrastructureService,
  cloud: CloudService,
): void {
  const authenticate = requireMcpAuthentication(authentication);
  router.all("/mcp", authenticate, async (request: Request, response: Response, next: NextFunction) => {
    const user = requireUser(request);
    const server = new McpServer({ name: "infraops-mcp", version: "0.1.0" });
    registerMcpCapabilities(server, { user, infrastructure, cloud });

    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    response.on("close", () => { transport.close().catch(() => undefined); });
    try {
      await server.connect(transport);
      await transport.handleRequest(request, response, request.body);
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });
}
