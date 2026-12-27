import type { NextFunction, Request, Response } from "express";
import { config } from "../config.js";

export function originCheck(request: Request, response: Response, next: NextFunction) {
  const mutating = ["POST", "PUT", "PATCH", "DELETE"].includes(request.method);
  if (/^\/graphql(?:\/|$)/i.test(request.path) && request.header("authorization")) {
    response.status(401).json({ error: "GraphQL requiere una sesión del panel" });
    return;
  }
  if (!mutating || request.path === "/mcp") { next(); return; }
  const origin = request.get("origin");
  if (!origin || origin !== new URL(config.publicUrl).origin) {
    response.status(403).json({ error: "Origen de solicitud no permitido" }); return;
  }
  next();
}
