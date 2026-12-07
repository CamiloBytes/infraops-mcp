import type { CloudAction, CloudActionRequest, CloudActionStatus, CloudConnection, CloudInstance, DiscoveredInstance, User } from "@infraops/contracts";
import type { Prisma, CloudInstance as InstanceRow } from "../generated/prisma/client.js";
import type { CloudRepository } from "../interfaces/cloud-repository.js";
import { ValidationError } from "../services/infrastructure-service.js";
import { can } from "../services/authorization-service.js";
import { prisma } from "./prisma.js";

const relations = { instance: true, requester: { select: { displayName: true } } } satisfies Prisma.CloudActionRequestInclude;
type RequestRow = Prisma.CloudActionRequestGetPayload<{ include: typeof relations }>;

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
  async listInstances(user: User) {
    const rows = await prisma.cloudInstance.findMany({
      where: user.allowedServerIds === null ? {} : { id: { in: user.allowedServerIds } }, orderBy: { name: "asc" },
    });
    return rows.map(mapInstance);
  }

  async getInstance(id: string) {
    const row = await prisma.cloudInstance.findUnique({ where: { id } });
    return row ? mapInstance(row) : null;
  }

  async importInstance(connection: CloudConnection, instance: DiscoveredInstance, actorId: string) {
    return prisma.$transaction(async (tx) => {
      // Upsert leaves the assigned ID and connection intact for existing policy and request references.
      const row = await tx.cloudInstance.upsert({
        where: { provider_scopeId_region_resourceId: {
          provider: connection.provider, scopeId: connection.scopeId, region: instance.region, resourceId: instance.resourceId,
        } },
        create: { ...instance, connectionId: connection.id, provider: connection.provider, scopeId: connection.scopeId },
        update: { name: instance.name, state: instance.state, os: instance.os, syncedAt: new Date() },
      });
      await tx.auditEvent.create({ data: { actorId, eventType: "cloud.instance.imported", targetType: "cloud-instance", targetId: row.id } });
      return mapInstance(row);
    });
  }

  async refreshInstance(id: string, instance: DiscoveredInstance) {
    const row = await prisma.cloudInstance.update({ where: { id }, data: {
      name: instance.name, state: instance.state, os: instance.os, syncedAt: new Date(),
    } });
    return mapInstance(row);
  }

  async createRequest(instanceId: string, action: CloudAction, actor: User) {
    try {
      return await prisma.$transaction(async (tx) => {
        const row = await tx.cloudActionRequest.create({ data: { instanceId, action, requestedBy: actor.id }, include: relations });
        await tx.auditEvent.create({ data: { actorId: actor.id, eventType: "cloud.action.requested", targetType: "cloud-action", targetId: row.id, details: { instanceId, action } } });
        return mapRequest(row);
      });
    } catch (error) {
      if (error instanceof Error && "code" in error && error.code === "P2002") {
        throw new ValidationError("Esta instancia ya tiene una solicitud activa. Revisa y concilia su resultado antes de pedir otra.");
      }
      throw error;
    }
  }

  async listRequests(user: User) {
    const rows = await prisma.cloudActionRequest.findMany({ where: {
      ...(user.allowedServerIds === null ? {} : { instanceId: { in: user.allowedServerIds } }),
      ...(can(user, "cloud:approve") ? {} : { requestedBy: user.id }),
    }, orderBy: { createdAt: "desc" }, take: 100, include: relations });
    return rows.map(mapRequest);
  }

  async getRequest(id: string) {
    const row = await prisma.cloudActionRequest.findUnique({ where: { id }, include: relations });
    return row ? mapRequest(row) : null;
  }

  async claimRequest(id: string, actor: User, decision: "executing" | "rejected") {
    return prisma.$transaction(async (tx) => {
      const changed = await tx.cloudActionRequest.updateMany({ where: {
        id, status: "pending", requestedBy: { not: actor.id },
        ...(actor.allowedServerIds === null ? {} : { instanceId: { in: actor.allowedServerIds } }),
      }, data: { status: decision, approvedBy: actor.id, approvedAt: new Date(), finishedAt: decision === "rejected" ? new Date() : null } });
      if (!changed.count) return null;
      await tx.auditEvent.create({ data: { actorId: actor.id, eventType: decision === "executing" ? "cloud.action.approved" : "cloud.action.rejected", targetType: "cloud-action", targetId: id } });
      const row = await tx.cloudActionRequest.findUniqueOrThrow({ where: { id }, include: relations });
      return mapRequest(row);
    });
  }

  async finishRequest(id: string, actorId: string, expected: CloudActionStatus[], status: CloudActionStatus, result: string) {
    return prisma.$transaction(async (tx) => {
      const changed = await tx.cloudActionRequest.updateMany({ where: { id, status: { in: expected } }, data: {
        status, result, finishedAt: ["succeeded", "failed", "rejected"].includes(status) ? new Date() : null,
      } });
      if (!changed.count) return null;
      await tx.auditEvent.create({ data: { actorId, eventType: "cloud.action.result", targetType: "cloud-action", targetId: id, details: { status } } });
      return mapRequest(await tx.cloudActionRequest.findUniqueOrThrow({ where: { id }, include: relations }));
    });
  }
}
