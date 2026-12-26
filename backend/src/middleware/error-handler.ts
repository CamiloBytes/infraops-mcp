import type { ErrorRequestHandler, RequestHandler } from "express";
import { z } from "zod";
import { AccessError, MissingEntityError, ValidationError } from "../services/infrastructure-service.js";

export const notFound: RequestHandler = (_request, response) => {
  response.status(404).json({ error: "Ruta no encontrada" });
};

export const errorHandler: ErrorRequestHandler = (error, request, response, _next) => {
  if (error instanceof z.ZodError) {
    response.status(400).json({ error: "Datos no válidos", issues: error.issues });
    return;
  }
  if (error instanceof ValidationError) {
    response.status(400).json({ error: error.message || "Datos no válidos" });
    return;
  }
  if (error instanceof AccessError) {
    response.status(403).json({ error: error.message || "Acceso denegado" });
    return;
  }
  if (error instanceof MissingEntityError) {
    response.status(404).json({ error: error.message || "No encontrado" });
    return;
  }
  const message = error instanceof Error ? error.message : String(error);
  console.error(`Error no controlado en ${request.method} ${request.path}: ${message}`);
  response.status(500).json({ error: "Error interno. Revisa la configuración y conectividad del servicio." });
};
