import type { CloudAction, CloudActionRequest, CloudActionStatus, CloudConnection, CloudInstance, DiscoveredInstance } from "@infraops/contracts";
import type { Prisma, CloudInstance as InstanceRow } from "../generated/prisma/client.js";
import type { CloudActionActor, CloudAuditSpec, CloudRepository, CloudRequestFilter } from "../interfaces/cloud-repository.js";
import type { ServerScope } from "../interfaces/infrastructure-repository.js";
import { ValidationError } from "../services/infrastructure-service.js";
import { prisma } from "./prisma.js";

const relations = { instance: true, requester: { select: { displayName: true } } } satisfies Prisma.CloudActionRequestInclude;
type RequestRow = Prisma.CloudActionRequestGetPayload<{ include: typeof relations }>;

function auditData(actorId: string, audit: CloudAuditSpec, targetId: string) {
  return {
    actorId,
    eventType: audit.eventType,
    targetType: audit.targetType,
    targetId,
    ...(audit.details ? { details: audit.details } : {}),
  };
}

function mapInstance(row: InstanceRow): CloudInstance {
  return { ...row, syncedAt: row.syncedAt.toISOString() };
}

function mapRequest(row: RequestRow): CloudActionRequest {
  return {
    id: row.id, instanceId: row.instanceId, instanceName: row.instance.name, provider: row.instance.provider,
    action: row.action, status: row.status, requestedBy: row.requestedBy,
    requestedByName: row.requester.displayName, approvedBy: row.approvedBy,
    createdAt: row.createdAt.toISOString(), approvedAt: row.approvedAt?.toISOString() ?? null,
    finishedAt: row.finishedAt?.toISOString() ?? null, result: row.result,
  };
}

export class PrismaCloudRepository implements CloudRepository {
  async listInstances(scope: ServerScope) {
    const rows = await prisma.cloudInstance.findMany({
      where: scope.allowedServerIds === null ? {} : { id: { in: scope.allowedServerIds } }, orderBy: { name: "asc" },
    });
    return rows.map(mapInstance);
  }

  async getInstance(id: string) {
    const row = await prisma.cloudInstance.findUnique({ where: { id } });
    return row ? mapInstance(row) : null;
  }

  async importInstance(connection: CloudConnection, instance: DiscoveredInstance, actorId: string, audit: CloudAuditSpec) {
    return prisma.$transaction(async (tx) => {
      // Upsert leaves the assigned ID and connection intact for existing policy and request references.
      const row = await tx.cloudInstance.upsert({
        where: { provider_scopeId_region_resourceId: {
          provider: connection.provider, scopeId: connection.scopeId, region: instance.region, resourceId: instance.resourceId,
        } },
        create: { ...instance, connectionId: connection.id, provider: connection.provider, scopeId: connection.scopeId },
        update: { name: instance.name, state: instance.state, os: instance.os, syncedAt: new Date() },
      });
      await tx.auditEvent.create({ data: auditData(actorId, audit, row.id) });
      return mapInstance(row);
    });
  }

  async refreshInstance(id: string, instance: DiscoveredInstance) {
    const row = await prisma.cloudInstance.update({ where: { id }, data: {
      name: instance.name, state: instance.state, os: instance.os, syncedAt: new Date(),
    } });
    return mapInstance(row);
  }

  async createRequest(instanceId: string, action: CloudAction, actor: CloudActionActor, audit: CloudAuditSpec) {
    try {
      return await prisma.$transaction(async (tx) => {
        const row = await tx.cloudActionRequest.create({ data: { instanceId, action, requestedBy: actor.id }, include: relations });
        await tx.auditEvent.create({ data: auditData(actor.id, audit, row.id) });
        return mapRequest(row);
      });
    } catch (error) {
      if (error instanceof Error && "code" in error && error.code === "P2002") {
        throw new ValidationError("Esta instancia ya tiene una solicitud activa. Revisa y concilia su resultado antes de pedir otra.");
      }
      throw error;
    }
  }

  async listRequests(filter: CloudRequestFilter) {
    const rows = await prisma.cloudActionRequest.findMany({ where: {
      ...(filter.allowedServerIds === null ? {} : { instanceId: { in: filter.allowedServerIds } }),
      ...(filter.requestedBy ? { requestedBy: filter.requestedBy } : {}),
    }, orderBy: { createdAt: "desc" }, take: 100, include: relations });
    return rows.map(mapRequest);
  }

  async getRequest(id: string) {
    const row = await prisma.cloudActionRequest.findUnique({ where: { id }, include: relations });
    return row ? mapRequest(row) : null;
  }

  async claimRequest(id: string, actor: CloudActionActor, decision: "executing" | "rejected", audit: CloudAuditSpec) {
    return prisma.$transaction(async (tx) => {
      const changed = await tx.cloudActionRequest.updateMany({ where: {
        id, status: "pending", requestedBy: { not: actor.id },
        ...(actor.allowedServerIds === null ? {} : { instanceId: { in: actor.allowedServerIds } }),
      }, data: { status: decision, approvedBy: actor.id, approvedAt: new Date(), finishedAt: decision === "rejected" ? new Date() : null } });
      if (!changed.count) return null;
      await tx.auditEvent.create({ data: auditData(actor.id, audit, id) });
      const row = await tx.cloudActionRequest.findUniqueOrThrow({ where: { id }, include: relations });
      return mapRequest(row);
    });
  }

  async finishRequest(id: string, actorId: string, expected: CloudActionStatus[], status: CloudActionStatus, result: string, audit: CloudAuditSpec) {
    return prisma.$transaction(async (tx) => {
      const changed = await tx.cloudActionRequest.updateMany({ where: { id, status: { in: expected } }, data: {
        status, result, finishedAt: ["succeeded", "failed", "rejected"].includes(status) ? new Date() : null,
      } });
      if (!changed.count) return null;
      await tx.auditEvent.create({ data: auditData(actorId, audit, id) });
      return mapRequest(await tx.cloudActionRequest.findUniqueOrThrow({ where: { id }, include: relations }));
    });
  }
}
