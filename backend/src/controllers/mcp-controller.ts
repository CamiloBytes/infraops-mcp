import type { NextFunction, Request, Response, Router } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";
import type { InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import type { AuthenticationService } from "../services/authentication-service.js";
import { AccessError, ConnectorError, MissingEntityError, ValidationError, type InfrastructureService } from "../services/infrastructure-service.js";
import { requireMcpAuthentication, requireUser } from "../middleware/authentication.js";
import type { CloudService } from "../services/cloud-service.js";
import { adminCommandIds } from "../interfaces/server-connector.js";

function textResult(value: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }] };
}

function toolError(error: unknown, fallback: string) {
  const displayable = error instanceof AccessError || error instanceof ConnectorError
    || error instanceof MissingEntityError || error instanceof ValidationError;
  return { ...textResult({ error: displayable ? error.message : fallback }), isError: true };
}

export function registerMcpController(
  router: Router,
  repository: InfrastructureRepository,
  authentication: AuthenticationService,
  infrastructure: InfrastructureService,
  cloud: CloudService,
): void {
  const authenticate = requireMcpAuthentication(authentication);
  router.all("/mcp", authenticate, async (request: Request, response: Response, next: NextFunction) => {
    const user = requireUser(request);
    const server = new McpServer({ name: "infraops-mcp", version: "0.1.0" });

    server.registerTool("cloud.instances", {
      description: "Lista instancias AWS y Azure importadas dentro de tu alcance. Sus ID se usan en acciones cloud.", inputSchema: {},
    }, async () => {
      try { return textResult(await cloud.list(user)); }
      catch (error) { return toolError(error, "No se pudo consultar el inventario cloud"); }
    });
    server.registerTool("cloud.refresh", {
      description: "Actualiza el estado de una instancia AWS o Azure autorizada.", inputSchema: { instanceId: z.uuid() },
    }, async ({ instanceId }) => {
      try { return textResult(await cloud.refresh(user, instanceId)); }
      catch (error) { return toolError(error, "No se pudo actualizar la instancia"); }
    });
    server.registerTool("cloud.request_action", {
      description: "Solicita encender, apagar o reiniciar una instancia. stop en Azure detiene y desasigna. Otra persona debe aprobar en el panel.",
      inputSchema: { instanceId: z.uuid(), action: z.enum(["start", "stop", "restart"]) },
    }, async ({ instanceId, action }) => {
      try { return textResult(await cloud.request(user, instanceId, action)); }
      catch (error) { return toolError(error, "No se pudo solicitar la operación cloud"); }
    });
    server.registerTool("cloud.actions", {
      description: "Consulta el estado de las solicitudes cloud visibles para tu cuenta.", inputSchema: {},
    }, async () => {
      try { return textResult(await cloud.listRequests(user)); }
      catch (error) { return toolError(error, "No se pudieron consultar las solicitudes cloud"); }
    });

    server.registerTool("servers.list", {
      description: "Lista los servidores a los que tu usuario tiene acceso.",
      inputSchema: {},
    }, async () => textResult(await infrastructure.listServers(user)));

    server.registerTool("servers.health", {
      description: "Consulta estado, uso de CPU, memoria, disco y tiempo activo de un servidor autorizado.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.serverHealth(user, serverId)); }
      catch (error) { return toolError(error, "No se pudo consultar el servidor"); }
    });

    server.registerTool("services.list", {
      description: "Lista los servicios del servidor autorizado.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.listServices(user, serverId)); }
      catch (error) { return toolError(error, "No se pudieron consultar los servicios"); }
    });

    server.registerTool("servers.list_files", {
      description: "Lista archivos regulares directamente publicados en /var/www/infraops-demo. No incluye enlaces simbólicos ni archivos ocultos.",
      inputSchema: { serverId: z.uuid() },
    }, async ({ serverId }, extra) => {
      try { return textResult(await infrastructure.listServerFiles(user, serverId, String(extra.requestId))); }
      catch (error) { return toolError(error, "No se pudieron listar los archivos publicados"); }
    });

    server.registerTool("servers.download_file", {
      description: "Descarga como Base64 un archivo regular dentro de /var/www/infraops-demo, con un máximo de 1 MiB.",
      inputSchema: { serverId: z.uuid(), fileName: z.string().min(1).max(128) },
    }, async ({ serverId, fileName }, extra) => {
      try {
        const file = await infrastructure.downloadServerFile(user, serverId, fileName, String(extra.requestId));
        return textResult({ fileName: file.fileName, size: file.size, encoding: "base64", content: file.content.toString("base64") });
      } catch (error) { return toolError(error, "No se pudo descargar el archivo"); }
    });

    server.registerTool("servers.write_file", {
      description: "Escribe UTF-8 de forma atómica únicamente en index.html dentro de /var/www/infraops-demo. Máximo 1 MiB.",
      inputSchema: { serverId: z.uuid(), fileName: z.literal("index.html"), content: z.string().max(1024 * 1024) },
    }, async ({ serverId, fileName, content }, extra) => {
      try { return textResult(await infrastructure.writeServerFile(user, serverId, fileName, content, String(extra.requestId))); }
      catch (error) { return toolError(error, "No se pudo escribir el archivo"); }
    });

    server.registerTool("servers.deploy", {
      description: "Valida y publica un documento HTML revisado en index.html dentro de /var/www/infraops-demo; no ejecuta comandos en el servidor. nginx servirá el HTML al navegador. Máximo 1 MiB.",
      inputSchema: { serverId: z.uuid(), html: z.string().max(1024 * 1024) },
    }, async ({ serverId, html }, extra) => {
      try { return textResult(await infrastructure.deployServerFile(user, serverId, html, String(extra.requestId))); }
      catch (error) { return toolError(error, "No se pudo publicar el documento"); }
    });

    server.registerTool("servers.run_command", {
      description: "Ejecuta una operación enumerada de administración nginx/sistema. Solo Root/Admin con servers:exec; no admite comandos ni argumentos libres.",
      inputSchema: { serverId: z.uuid(), command: z.enum(adminCommandIds) },
    }, async ({ serverId, command }, extra) => {
      try { return textResult(await infrastructure.runAdminCommand(user, serverId, command, String(extra.requestId))); }
      catch (error) { return toolError(error, "No se pudo ejecutar la operación permitida"); }
    });

    server.registerTool("services.request_action", {
      description: "Solicita iniciar, detener o reiniciar un servicio. La solicitud queda pendiente hasta que otro administrador la apruebe en el panel.",
      inputSchema: { serverId: z.string().uuid(), serviceName: z.string().min(1).max(128), action: z.enum(["start", "stop", "restart"]) },
    }, async ({ serverId, serviceName, action }) => {
      try {
        const pending = await infrastructure.requestServiceAction(user, serverId, serviceName, action);
        await repository.addAudit(user.id, "action.requested.via-mcp", "action", pending.id, { serverId, serviceName, action });
        return textResult({ ...pending, message: "Pendiente de aprobación en el panel InfraOps." });
      } catch (error) {
        return toolError(error, "No se pudo crear la solicitud");
      }
    });

    server.registerTool("actions.list", {
      description: "Consulta las solicitudes de cambio que puedes revisar.",
      inputSchema: {},
    }, async () => textResult(await repository.listActions(user)));

    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    response.on("close", () => { void transport.close(); });
    try {
      await server.connect(transport);
      await transport.handleRequest(request, response, request.body);
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });
}
