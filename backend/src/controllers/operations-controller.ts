import type { Router } from "express";
import { z } from "zod";
import type { InfrastructureRepository } from "../interfaces/index.js";
import type { InfrastructureService } from "../services/index.js";
import { requireAuthentication, rateLimit } from "../middleware/index.js";

const requestSchema = z.object({
  operationId: z.string().trim().min(1).max(120),
  serverId: z.string().uuid("Identificador de servidor no válido"),
  params: z.record(z.string(), z.unknown()).optional(),
  justification: z.string().trim().min(1, "La justificación es obligatoria").max(500, "La justificación no puede superar 500 caracteres"),
  ticket: z.string().trim().min(1, "El ticket es obligatorio").max(100, "El ticket no puede superar 100 caracteres").regex(/^[A-Za-z0-9_.\/-]+$/, "El ticket contiene caracteres no permitidos"),
  breakGlass: z.boolean().optional(),
});

const operationWindowSchema = z.object({
  name: z.string().trim().min(1).max(120),
  kind: z.enum(["maintenance", "freeze"]),
  serverId: z.string().uuid("Identificador de servidor no válido").nullable().optional(),
  startsAt: z.string().trim().min(1).max(64),
  endsAt: z.string().trim().min(1).max(64),
});

const operationIdSchema = z.string().uuid("Identificador de solicitud no válido");

export function registerOperationsController(router: Router, repository: InfrastructureRepository, infrastructure: InfrastructureService): void {
  const requireAuth = requireAuthentication(repository);

  router.get("/api/operations/catalog", requireAuth, async (request, response, next) => {
    try {
      response.json({ operations: await infrastructure.listOperationCatalog(request.user!) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.get("/api/operations", requireAuth, async (request, response, next) => {
    try {
      response.json({ operations: await infrastructure.listOperations(request.user!) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.get("/api/operations/windows", requireAuth, async (request, response, next) => {
    try {
      response.json({ windows: await infrastructure.listOperationWindows(request.user!) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/operations/windows", requireAuth, rateLimit(60, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const input = operationWindowSchema.parse(request.body);
      response.status(201).json({ window: await infrastructure.createOperationWindow(request.user!, input) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.delete("/api/operations/windows/:id", requireAuth, rateLimit(60, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const id = operationIdSchema.parse(request.params.id);
      response.json({ deleted: await infrastructure.deleteOperationWindow(request.user!, id) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.get("/api/operations/:id", requireAuth, async (request, response, next) => {
    try {
      const id = operationIdSchema.parse(request.params.id);
      response.json({ operation: await infrastructure.getOperation(request.user!, id) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/operations", requireAuth, rateLimit(300, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const input = requestSchema.parse(request.body);
      const operation = await infrastructure.requestOperation(request.user!, input);
      response.status(201).json({ operation });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/operations/:id/retry", requireAuth, rateLimit(60, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const id = operationIdSchema.parse(request.params.id);
      response.status(201).json({ operation: await infrastructure.retryOperation(request.user!, id) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/operations/:id/approve", requireAuth, rateLimit(40, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const id = operationIdSchema.parse(request.params.id);
      response.json({ operation: await infrastructure.approveOperation(request.user!, id) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/operations/:id/cancel", requireAuth, rateLimit(60, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const id = operationIdSchema.parse(request.params.id);
      response.json({ operation: await infrastructure.cancelOperation(request.user!, id) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/operations/:id/reject", requireAuth, rateLimit(40, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const id = operationIdSchema.parse(request.params.id);
      response.json({ operation: await infrastructure.rejectOperation(request.user!, id) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });
}
