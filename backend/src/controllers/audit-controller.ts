import type { Router } from "express";
import { z } from "zod";
import type { InfrastructureRepository } from "../interfaces/index.js";
import type { InfrastructureService } from "../services/index.js";
import { requireAuthentication, requirePermission, rateLimit } from "../middleware/index.js";

const isoDateSchema = z.string().trim().max(64).refine((value) => !Number.isNaN(Date.parse(value)), "Fecha inválida");

const auditExportQuerySchema = z.object({
  format: z.enum(["jsonl", "csv"]).default("jsonl"),
  eventType: z.string().trim().min(1).max(120).regex(/^[A-Za-z0-9._:-]+$/, "Tipo de evento no válido").optional(),
  actor: z.string().trim().min(1).max(200).optional(),
  targetType: z.string().trim().min(1).max(100).optional(),
  targetId: z.string().trim().min(1).max(200).optional(),
  from: isoDateSchema.optional(),
  to: isoDateSchema.optional(),
  limit: z.coerce.number().int().min(1).max(5000).default(1000),
});

function csvCell(value: unknown): string {
  const text = value === null || value === undefined ? "" : String(value);
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function exportFileName(format: "jsonl" | "csv"): string {
  return `infraops-audit-${new Date().toISOString().replace(/[:.]/g, "-")}.${format}`;
}

export function registerAuditController(router: Router, repository: InfrastructureRepository, infrastructure: InfrastructureService): void {
  const requireAuth = requireAuthentication(repository);

  router.get("/api/audit/export", requireAuth, requirePermission("audit:read"), rateLimit(60, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const query = auditExportQuerySchema.parse(request.query);
      const result = await infrastructure.exportAudit(request.user!, query);
      response.setHeader("Cache-Control", "no-store");
      response.setHeader("Content-Disposition", `attachment; filename="${exportFileName(result.format)}"`);
      if (result.format === "csv") {
        const header = ["createdAt", "chainIndex", "previousHash", "hash", "eventType", "targetType", "targetId", "actorId", "email", "displayName", "detailsJson"];
        const rows = result.events.map((event) => [
          event.createdAt,
          event.chainIndex ?? "",
          event.previousHash ?? "",
          event.hash ?? "",
          event.eventType,
          event.targetType ?? "",
          event.targetId ?? "",
          event.actorId ?? "",
          event.email ?? "",
          event.displayName ?? "",
          JSON.stringify(event.details ?? {}),
        ].map(csvCell).join(","));
        response.type("text/csv; charset=utf-8").send([header.join(","), ...rows].join("\r\n") + "\r\n");
        return;
      }
      response.type("application/x-ndjson; charset=utf-8").send(result.events.map((event) => JSON.stringify(event)).join("\n") + (result.events.length ? "\n" : ""));
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.get("/api/audit/verify", requireAuth, requirePermission("audit:read"), rateLimit(30, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const result = await infrastructure.verifyAudit(request.user!);
      response.json(result);
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });
}
