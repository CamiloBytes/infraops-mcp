import type { CloudAuditSpec } from "../interfaces/cloud-repository.js";
import type { CloudConnectionRepository, StoredCloudConnection } from "../interfaces/cloud-connection-repository.js";
import { prisma } from "./prisma.js";

export class PrismaCloudConnectionRepository implements CloudConnectionRepository {
  list() {
    return prisma.cloudConnection.findMany({ orderBy: { createdAt: "asc" } });
  }

  get(id: string) {
    return prisma.cloudConnection.findUnique({ where: { id } });
  }

  async create(input: StoredCloudConnection, actorId: string, audit: CloudAuditSpec) {
    await prisma.$transaction(async (tx) => {
      await tx.cloudConnection.create({ data: input });
      await tx.auditEvent.create({ data: {
        actorId, eventType: audit.eventType, targetType: audit.targetType, targetId: input.id,
        ...(audit.details ? { details: audit.details } : {}),
      } });
    });
  }
}
