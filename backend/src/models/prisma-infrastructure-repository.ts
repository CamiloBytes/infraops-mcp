import bcrypt from "bcryptjs";
import type { Prisma, Server as ServerRow, User as UserRow } from "../generated/prisma/client.js";
import type { AuditDetails, AuditEntry, InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import type { ActionRequest, ActionStatus, ConnectorType, OsType, PublicServer, Role, ServerRecord, ServiceAction, User } from "../types/domain.js";
import type { ServerStorageInput } from "../types/domain.js";
import { prisma } from "./prisma.js";
import { config } from "../config.js";
import { can } from "../services/authorization-service.js";

function mapUser(row: UserRow): User {
  const overrides = row.permissionOverrides;
  const permissionOverrides = overrides && typeof overrides === "object" && !Array.isArray(overrides)
    ? Object.fromEntries(Object.entries(overrides).filter((entry): entry is [string, boolean] => typeof entry[1] === "boolean"))
    : {};
  return {
    id: row.id,
    email: row.email,
    displayName: row.displayName,
    role: row.role,
    provider: row.provider,
    allowedServerIds: row.allServersAllowed ? null : row.allowedServerIds,
    permissionOverrides,
  };
}

function mapServer(row: ServerRow): ServerRecord {
  return {
    id: row.id, name: row.name, host: row.host, os: row.os,
    connector: row.connector, port: row.port, location: row.location,
    credentialCiphertext: row.credentialCiphertext, tags: row.tags,
    createdAt: row.createdAt.toISOString(),
  };
}

function mapPublicServer(row: ServerRow): PublicServer {
  const { credentialCiphertext, ...server } = mapServer(row);
  return { ...server, credentialConfigured: Boolean(credentialCiphertext) };
}

const actionRelations = { server: { select: { name: true } }, requester: { select: { displayName: true } } } satisfies Prisma.ActionRequestInclude;

function mapAction(row: Prisma.ActionRequestGetPayload<{ include: typeof actionRelations }>): ActionRequest {
  return {
    id: row.id,
    serverId: row.serverId,
    serverName: row.server.name,
    serviceName: row.serviceName,
    action: row.action,
    requestedBy: row.requestedBy,
    requestedByName: row.requester.displayName,
    approvedBy: row.approvedBy,
    status: row.status,
    createdAt: row.createdAt.toISOString(),
    finishedAt: row.finishedAt?.toISOString() ?? null,
    result: row.result,
  };
}

export class PrismaInfrastructureRepository implements InfrastructureRepository {
  async getUserById(id: string): Promise<User | null> {
    const row = await prisma.user.findUnique({ where: { id } });
    return row ? mapUser(row) : null;
  }

  async verifyLocalUser(email: string, password: string): Promise<User | null> {
    const row = await prisma.user.findFirst({ where: { provider: "local", email: { equals: email, mode: "insensitive" } } });
    if (!row?.passwordHash || !(await bcrypt.compare(password, row.passwordHash))) return null;
    return mapUser(row);
  }

  async findOrCreateOidcUser(input: { sub: string; email: string; name: string; groups: string[] }): Promise<User> {
    const email = input.email.trim().toLowerCase();
    if (!email) throw new Error("El proveedor OIDC no entregó un correo electrónico");
    const existing = await prisma.user.findUnique({ where: { email } });
    if (existing && existing.provider !== "oidc") throw new Error("El correo del proveedor SSO ya pertenece a una cuenta local");
    const groupSet = new Set(input.groups);
    let role: Role = "reader";
    if (groupSet.has(config.oidcRootGroup) || config.bootstrapAdminEmails.includes(email)) role = "root";
    else if (groupSet.has(config.oidcAdminGroup)) role = "admin";
    else if (groupSet.has(config.oidcOperatorGroup)) role = "operator";
    const row = await prisma.user.upsert({
      where: { provider_subject: { provider: "oidc", subject: input.sub } },
      create: { provider: "oidc", subject: input.sub, email, displayName: input.name || email, role },
      update: { email, displayName: input.name || email, role },
    });
    return mapUser(row);
  }

  async listUsers(): Promise<User[]> {
    const rows = await prisma.user.findMany({ orderBy: { createdAt: "asc" } });
    return rows.map(mapUser);
  }

  async updateUserPolicy(id: string, role: Role, allowedServerIds: string[] | null, permissionOverrides: Record<string, boolean>): Promise<User | null> {
    const updated = await prisma.user.updateMany({
      where: { id },
      data: { role, allowedServerIds: allowedServerIds ?? [], allServersAllowed: allowedServerIds === null, permissionOverrides },
    });
    if (!updated.count) return null;
    const row = await prisma.user.findUnique({ where: { id } });
    return row ? mapUser(row) : null;
  }

  async insertServer(input: ServerStorageInput): Promise<PublicServer> {
    const row = await prisma.server.create({ data: input });
    return mapPublicServer(row);
  }

  async updateServer(id: string, input: ServerStorageInput): Promise<PublicServer | null> {
    const updated = await prisma.server.updateMany({ where: { id }, data: input });
    if (!updated.count) return null;
    const row = await prisma.server.findUnique({ where: { id } });
    return row ? mapPublicServer(row) : null;
  }

  async getServer(id: string): Promise<ServerRecord | null> {
    const row = await prisma.server.findUnique({ where: { id } });
    return row ? mapServer(row) : null;
  }

  async listServers(user: User): Promise<PublicServer[]> {
    const rows = await prisma.server.findMany({
      where: user.allowedServerIds === null ? undefined : { id: { in: user.allowedServerIds } },
      orderBy: { createdAt: "desc" },
    });
    return rows.map(mapPublicServer);
  }

  async deleteServer(id: string): Promise<boolean> {
    const result = await prisma.server.deleteMany({ where: { id } });
    return result.count > 0;
  }

  async createAction(input: { serverId: string; serviceName: string; action: ServiceAction; requestedBy: User }): Promise<ActionRequest> {
    const row = await prisma.actionRequest.create({
      data: { serverId: input.serverId, serviceName: input.serviceName, action: input.action, requestedBy: input.requestedBy.id },
      include: actionRelations,
    });
    return mapAction(row);
  }

  async listActions(user: User): Promise<ActionRequest[]> {
    const isElevated = can(user, "actions:approve");
    const rows = await prisma.actionRequest.findMany({
      where: isElevated
        ? user.allowedServerIds === null ? undefined : { serverId: { in: user.allowedServerIds } }
        : { requestedBy: user.id, ...(user.allowedServerIds === null ? {} : { serverId: { in: user.allowedServerIds } }) },
      include: actionRelations,
      orderBy: { createdAt: "desc" }, take: 100,
    });
    return rows.map(mapAction);
  }

  async getAction(id: string, user: User): Promise<ActionRequest | null> {
    const row = await prisma.actionRequest.findFirst({
      where: {
        id,
        ...(can(user, "actions:approve") ? {} : { requestedBy: user.id }),
        ...(user.allowedServerIds !== null ? { serverId: { in: user.allowedServerIds } } : {}),
      },
      include: actionRelations,
    });
    return row ? mapAction(row) : null;
  }

  async decideAction(id: string, approver: User, decision: "approved" | "rejected"): Promise<ActionRequest | null> {
    return prisma.$transaction(async (transaction) => {
      const result = await transaction.actionRequest.updateMany({
        where: {
          id, status: "pending", requestedBy: { not: approver.id },
          ...(approver.allowedServerIds === null ? {} : { serverId: { in: approver.allowedServerIds } }),
        },
        data: { status: decision, approvedBy: approver.id, ...(decision === "rejected" ? { finishedAt: new Date() } : {}) },
      });
      if (!result.count) return null;
      const row = await transaction.actionRequest.findUnique({ where: { id }, include: actionRelations });
      return row ? mapAction(row) : null;
    });
  }

  async finishAction(id: string, status: Extract<ActionStatus, "succeeded" | "failed">, result: string): Promise<void> {
    await prisma.actionRequest.updateMany({ where: { id, status: "approved" }, data: { status, result, finishedAt: new Date() } });
  }

  async addAudit(actorId: string | null, eventType: string, targetType?: string, targetId?: string, details: AuditDetails = {}): Promise<void> {
    await prisma.auditEvent.create({ data: { actorId, eventType, targetType, targetId, details } });
  }

  async listAudit(limit = 100): Promise<AuditEntry[]> {
    const rows = await prisma.auditEvent.findMany({
      include: { actor: { select: { email: true, displayName: true } } }, orderBy: { createdAt: "desc" }, take: limit,
    });
    return rows.map((row) => ({ id: row.id, eventType: row.eventType, targetType: row.targetType, targetId: row.targetId, details: row.details, createdAt: row.createdAt.toISOString(), email: row.actor?.email ?? null, displayName: row.actor?.displayName ?? null }));
  }

  async createApiToken(userId: string, tokenHash: string, label: string) {
    const row = await prisma.apiToken.create({ data: { userId, tokenHash, label } });
    return { id: row.id, label: row.label, createdAt: row.createdAt.toISOString() };
  }

  async verifyApiToken(tokenHash: string): Promise<User | null> {
    const row = await prisma.apiToken.findFirst({
      where: { tokenHash, ...(config.env === "production" ? { user: { provider: "oidc" } } : {}) },
      include: { user: true },
    });
    if (!row) return null;
    const result = await prisma.apiToken.updateMany({ where: { id: row.id }, data: { lastUsedAt: new Date() } });
    return result.count ? mapUser(row.user) : null;
  }

  async listApiTokens(userId: string) {
    const rows = await prisma.apiToken.findMany({ where: { userId }, orderBy: { createdAt: "desc" } });
    return rows.map((row) => ({ id: row.id, label: row.label, createdAt: row.createdAt.toISOString(), lastUsedAt: row.lastUsedAt?.toISOString() ?? null }));
  }

  async revokeApiToken(userId: string, tokenId: string): Promise<boolean> {
    const result = await prisma.apiToken.deleteMany({ where: { id: tokenId, userId } });
    return result.count > 0;
  }
}

export const infrastructureRepository = new PrismaInfrastructureRepository();
