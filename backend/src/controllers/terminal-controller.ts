import { ServerResponse, type IncomingMessage, type Server as HttpServer } from "node:http";
import type { Server as HttpsServer } from "node:https";
import type { Duplex } from "node:stream";
import type { Request, Response } from "express";
import type session from "express-session";
import { WebSocket, WebSocketServer } from "ws";
import { z } from "zod";
import { config } from "../config.js";
import { createSessionMiddleware } from "../app.js";
import type { InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import type { TerminalHandle } from "../interfaces/server-connector.js";
import { can, canAccessServer } from "../services/authorization-service.js";
import { InfrastructureService } from "../services/infrastructure-service.js";

const terminalMessage = z.discriminatedUnion("type", [
  z.object({ type: z.literal("input"), data: z.string().min(1).max(4096) }),
  z.object({ type: z.literal("resize"), cols: z.number().int().min(40).max(240), rows: z.number().int().min(10).max(80) }),
]);
const MAX_IDLE_MS = 10 * 60_000;
const MAX_SESSION_MS = 30 * 60_000;
const MAX_BUFFERED_BYTES = 512 * 1024;

function rejectUpgrade(socket: Duplex, status: number) {
  if (socket.destroyed) return;
  const reason = status === 401 ? "Unauthorized" : status === 403 ? "Forbidden" : status === 404 ? "Not Found" : "Bad Request";
  socket.end(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
}

export function attachTerminalGateway(
  server: HttpServer | HttpsServer,
  repository: InfrastructureRepository,
  infrastructure: InfrastructureService,
  sessionStore: session.Store,
) {
  const parser = createSessionMiddleware(sessionStore);
  const sockets = new WebSocketServer({ noServer: true, maxPayload: 8 * 1024, perMessageDeflate: false });
  const activeByUser = new Map<string, number>();

  async function upgrade(request: IncomingMessage, socket: Duplex, head: Buffer) {
    const url = new URL(request.url ?? "/", config.publicUrl);
    if (url.pathname !== "/api/terminal") { rejectUpgrade(socket, 404); return; }
    if (request.method !== "GET") { rejectUpgrade(socket, 400); return; }
    if (request.headers.origin !== new URL(config.publicUrl).origin || request.headers.authorization) {
      rejectUpgrade(socket, 403); return;
    }
    const serverId = url.searchParams.get("serverId");
    if (!serverId || !z.uuid().safeParse(serverId).success || [...url.searchParams.keys()].some((key) => key !== "serverId") || url.searchParams.getAll("serverId").length !== 1) {
      rejectUpgrade(socket, 400); return;
    }
    const response = new ServerResponse(request);
    try {
      await new Promise<void>((resolve, reject) => parser(request as Request, response as unknown as Response, (error?: unknown) => error ? reject(error) : resolve()));
      const userId = (request as Request).session?.userId;
      if (!userId) { rejectUpgrade(socket, 401); return; }
      const user = await repository.getUserById(userId);
      if (!user || (config.env === "production" && user.provider !== "oidc")) { rejectUpgrade(socket, 401); return; }
      if ((user.role !== "root" && user.role !== "admin") || !can(user, "servers:terminal") || !can(user, "servers:read") || !can(user, "servers:connect") || !canAccessServer(user, serverId)) {
        repository.addAudit(user.id, "server.terminal.denied", "server", serverId, { reason: "permission" }).catch(() => undefined);
        rejectUpgrade(socket, 403); return;
      }
      if ((activeByUser.get(user.id) ?? 0) >= 2) { rejectUpgrade(socket, 403); return; }
      sockets.handleUpgrade(request, socket, head, (websocket) => {
        activeByUser.set(user.id, (activeByUser.get(user.id) ?? 0) + 1);
        let terminal: TerminalHandle | null = null;
        let closed = false;
        let idleTimer: ReturnType<typeof setTimeout>;
        const maxTimer = setTimeout(() => websocket.close(1000, "Tiempo máximo alcanzado"), MAX_SESSION_MS);
        const refreshIdle = () => {
          clearTimeout(idleTimer);
          idleTimer = setTimeout(() => websocket.close(1000, "Sesión inactiva"), MAX_IDLE_MS);
        };
        refreshIdle();
        const cleanup = () => {
          if (closed) return;
          closed = true;
          clearTimeout(idleTimer);
          clearTimeout(maxTimer);
          terminal?.close();
          const next = (activeByUser.get(user.id) ?? 1) - 1;
          if (next > 0) activeByUser.set(user.id, next);
          else activeByUser.delete(user.id);
        };
        websocket.on("close", cleanup);
        websocket.on("message", (raw, isBinary) => {
          if (isBinary || !terminal) { websocket.close(1008, "Mensaje no permitido"); return; }
          let message: z.infer<typeof terminalMessage>;
          try { message = terminalMessage.parse(JSON.parse(raw.toString("utf8"))); }
          catch { websocket.close(1008, "Mensaje no válido"); return; }
          refreshIdle();
          if (message.type === "input") terminal.write(message.data);
          else terminal.resize(message.cols, message.rows);
        });
        infrastructure.openTerminal(user, serverId,
          (data) => {
            if (websocket.readyState !== WebSocket.OPEN) return;
            if (websocket.bufferedAmount > MAX_BUFFERED_BYTES) { websocket.close(1009, "Salida demasiado grande"); return; }
            websocket.send(JSON.stringify({ type: "data", data }));
          },
          () => { if (websocket.readyState === WebSocket.OPEN) websocket.close(1000, "Terminal cerrada"); },
        ).then((handle) => {
          if (closed) { handle.close(); return; }
          terminal = handle;
          websocket.send(JSON.stringify({ type: "ready" }));
        }).catch(() => {
          if (websocket.readyState === WebSocket.OPEN) {
            websocket.send(JSON.stringify({ type: "error", message: "No se pudo abrir la terminal SSH. Revisa la conexión y tus permisos." }));
            websocket.close(1011, "Conexión SSH fallida");
          }
        });
      });
    } catch {
      rejectUpgrade(socket, 403);
    }
  }

  const onUpgrade = (request: IncomingMessage, socket: Duplex, head: Buffer) => {
    upgrade(request, socket, head).catch(() => rejectUpgrade(socket, 403));
  };
  server.on("upgrade", onUpgrade);
  return {
    close: () => {
      server.off("upgrade", onUpgrade);
      for (const websocket of sockets.clients) websocket.terminate();
      sockets.close();
    },
  };
}
