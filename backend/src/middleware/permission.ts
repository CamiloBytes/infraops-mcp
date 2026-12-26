import type { NextFunction, Request, Response } from "express";
import { can } from "../services/authorization-service.js";
import { AccessError } from "../services/infrastructure-service.js";
import { requireUser } from "./authentication.js";

/**
 * Middleware que exige un permiso concreto sobre el usuario autenticado.
 * Falla cerrado: si no hay sesión o no hay permiso, responde 401/403 sin exponer detalles.
 */
export function requirePermission(permission: string) {
  return (request: Request, response: Response, next: NextFunction) => {
    try {
      const user = requireUser(request);
      if (!can(user, permission)) {
        response.status(403).json({ error: `No tienes el permiso "${permission}" para esta acción.` });
        return;
      }
      next();
    } catch (error) {
      if (error instanceof AccessError) {
        response.status(403).json({ error: error.message });
        return;
      }
      if ((error as Error).message === "Se requiere una sesión autenticada") {
        response.status(401).json({ error: "Inicia sesión para continuar" });
        return;
      }
      next(error);
    }
  };
}
