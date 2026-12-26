import type { NextFunction, Request, Response } from "express";
import type { InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import type { AuthenticationService } from "../services/authentication-service.js";
import { config } from "../config.js";

export function requireAuthentication(repository: InfrastructureRepository) {
  return async (request: Request, response: Response, next: NextFunction) => {
    try {
      const id = request.session.userId;
      if (!id) { response.status(401).json({ error: "Inicia sesión para continuar" }); return; }
      const user = await repository.getUserById(id);
      if (!user || (config.env === "production" && !config.installed && user.provider !== "oidc")) {
        request.session.destroy(() => undefined);
        response.status(401).json({ error: "La sesión ya no es válida" });
        return;
      }
      request.user = user;
      next();
    } catch (error) { next(error); }
  };
}

export function requireMcpAuthentication(authentication: AuthenticationService) {
  return async (request: Request, response: Response, next: NextFunction) => {
    const authorization = request.header("authorization");
    const match = authorization?.match(/^Bearer\s+(.+)$/i);
    if (match) {
      try {
        const user = await authentication.authenticateApiToken(match[1]!);
        if (!user) { response.status(401).json({ error: "Token MCP inválido o revocado" }); return; }
        request.user = user;
        next();
      } catch (error) { next(error); }
      return;
    }
    response.status(401).json({ error: "Se requiere un token MCP" });
  };
}

export function requireUser(request: Request) {
  if (!request.user) throw new Error("Se requiere una sesión autenticada");
  return request.user;
}
