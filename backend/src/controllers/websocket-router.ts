import type { IncomingMessage, Server as HttpServer } from "node:http";
import type { Server as HttpsServer } from "node:https";
import type { Duplex } from "node:stream";
import { config } from "../config.js";

export type UpgradeHandler = (request: IncomingMessage, socket: Duplex, head: Buffer) => Promise<void> | void;

const reasons: Record<number, string> = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  408: "Request Timeout",
  429: "Too Many Requests",
  503: "Service Unavailable",
};

/** Rechaza un intento de upgrade HTTP antes de abrir el WebSocket. */
export function rejectUpgrade(socket: Duplex, status: number): void {
  if (socket.destroyed) return;
  const reason = reasons[status] ?? "Bad Request";
  socket.end(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
}

/**
 * Enrutador único de upgrades WebSocket por pathname. Evita que dos gateways
 * registren listeners `upgrade` en paralelo y se rechacen mutuamente.
 */
export function attachUpgradeRouter(server: HttpServer | HttpsServer, routes: Record<string, UpgradeHandler>): () => void {
  const onUpgrade = (request: IncomingMessage, socket: Duplex, head: Buffer) => {
    let pathname: string;
    try {
      pathname = new URL(request.url ?? "/", config.publicUrl).pathname;
    } catch {
      rejectUpgrade(socket, 400);
      return;
    }
    const handler = routes[pathname];
    if (!handler) {
      rejectUpgrade(socket, 404);
      return;
    }
    Promise.resolve()
      .then(() => handler(request, socket, head))
      .catch(() => rejectUpgrade(socket, 403));
  };
  server.on("upgrade", onUpgrade);
  return () => server.off("upgrade", onUpgrade);
}
