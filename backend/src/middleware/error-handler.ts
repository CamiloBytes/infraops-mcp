import type { ErrorRequestHandler, RequestHandler } from "express";
import { z } from "zod";

export const notFound: RequestHandler = (_request, response) => {
  response.status(404).json({ error: "Ruta no encontrada" });
};

export const errorHandler: ErrorRequestHandler = (error, request, response, _next) => {
  if (error instanceof z.ZodError) {
    response.status(400).json({ error: "Datos no válidos", issues: error.issues });
    return;
  }
  const message = error instanceof Error ? error.message : String(error);
  console.error(`Error no controlado en ${request.method} ${request.path}: ${message}`);
  response.status(500).json({ error: "Error interno. Revisa la configuración y conectividad del servicio." });
};
