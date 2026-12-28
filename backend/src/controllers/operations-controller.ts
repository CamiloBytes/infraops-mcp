import type { Router } from "express";
import type { InfrastructureRepository } from "../interfaces/index.js";
import type { InfrastructureService } from "../services/index.js";
import { requireAuthentication, rateLimit } from "../middleware/index.js";
import { operationPreviewSchema, operationRequestIdSchema, operationRequestSchema, operationWindowInputSchema } from "../validation/inputs.js";

export function registerOperationsController(router: Router, repository: InfrastructureRepository, infrastructure: InfrastructureService): void {
  const requireAuth = requireAuthentication(repository);

  router.get("/api/operations/catalog", requireAuth, async (request, response, next) => {
    try {
      response.json({
        operations: await infrastructure.listOperationCatalog(request.user!),
        integrity: await infrastructure.getOperationCatalogIntegrity(request.user!),
      });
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
      const input = operationWindowInputSchema.parse(request.body);
      response.status(201).json({ window: await infrastructure.createOperationWindow(request.user!, input) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.delete("/api/operations/windows/:id", requireAuth, rateLimit(60, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const id = operationRequestIdSchema.parse(request.params.id);
      response.json({ deleted: await infrastructure.deleteOperationWindow(request.user!, id) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.get("/api/operations/runbooks", requireAuth, async (request, response, next) => {
    try {
      response.json(await infrastructure.listRunbooks(request.user!));
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/operations/preview", requireAuth, rateLimit(120, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const input = operationPreviewSchema.parse(request.body);
      response.json({ preview: await infrastructure.previewOperation(request.user!, input) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.get("/api/operations/:id", requireAuth, async (request, response, next) => {
    try {
      const id = operationRequestIdSchema.parse(request.params.id);
      response.json({ operation: await infrastructure.getOperation(request.user!, id) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/operations", requireAuth, rateLimit(300, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const input = operationRequestSchema.parse(request.body);
      const operation = await infrastructure.requestOperation(request.user!, input);
      response.status(201).json({ operation });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/operations/:id/retry", requireAuth, rateLimit(60, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const id = operationRequestIdSchema.parse(request.params.id);
      response.status(201).json({ operation: await infrastructure.retryOperation(request.user!, id) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/operations/:id/approve", requireAuth, rateLimit(40, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const id = operationRequestIdSchema.parse(request.params.id);
      response.json({ operation: await infrastructure.approveOperation(request.user!, id) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/operations/:id/cancel", requireAuth, rateLimit(60, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const id = operationRequestIdSchema.parse(request.params.id);
      response.json({ operation: await infrastructure.cancelOperation(request.user!, id) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/operations/:id/reject", requireAuth, rateLimit(40, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const id = operationRequestIdSchema.parse(request.params.id);
      response.json({ operation: await infrastructure.rejectOperation(request.user!, id) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });
}
