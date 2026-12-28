import type { Prisma, Server as ServerRow, User as UserRow } from "../generated/prisma/client.js";
import type { ActionActor, ActionFilter, ApiTokenOwner, AuditDetails, AuditEntry, AuditFilter, FileChangeActor, FileChangeFilter, InfrastructureRepository, LocalUserCredentials, ServerScope } from "../interfaces/infrastructure-repository.js";
import type { ActionRequest, ActionStatus, FileChangeOperation, FileChangeRequest, FileChangeStatus, OperationRequest, OperationStatus, OperationWindow, PublicServer, Role, ServerRecord, ServiceAction, User } from "../types/domain.js";
import type { ServerStorageInput } from "../types/domain.js";
import type { OperationQueueRecord, OperationQueueTransaction } from "../operations/queue.js";
import { AUDIT_GENESIS_HASH, computeAuditHash } from "../audit-integrity.js";
import { prisma } from "./prisma.js";

function isUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}

function isUniqueViolation(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  const code = "code" in error ? String((error as { code?: unknown }).code) : "";
  if (code === "P2002") return true;
  const meta = "meta" in error ? (error as { meta?: { code?: unknown } }).meta : undefined;
  if (meta && String(meta.code) === "23505") return true;
  return error instanceof Error && /23505|duplicate key|unique constraint/i.test(error.message);
}

function mapPermissionOverrides(raw: unknown): Record<string, boolean> {
  return raw && typeof raw === "object" && !Array.isArray(raw)
    ? Object.fromEntries(Object.entries(raw).filter((entry): entry is [string, boolean] => typeof entry[1] === "boolean"))
    : {};
}

function mapUser(row: UserRow): User {
  return {
    id: row.id,
    email: row.email,
    displayName: row.displayName,
    role: row.role,
    provider: row.provider,
    allowedServerIds: row.allServersAllowed ? null : row.allowedServerIds,
    permissionOverrides: mapPermissionOverrides(row.permissionOverrides),
  };
}

function mapServer(row: ServerRow): ServerRecord {
  return {
    id: row.id, name: row.name, host: row.host, os: row.os,
    connector: row.connector, port: row.port, location: row.location,
    credentialCiphertext: row.credentialCiphertext, tags: row.tags,
    fileRoots: row.fileRoots,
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

const fileChangeRelations = { server: { select: { name: true } }, requester: { select: { displayName: true } } } satisfies Prisma.FileChangeRequestInclude;

function mapFileChange(row: Prisma.FileChangeRequestGetPayload<{ include: typeof fileChangeRelations }>): FileChangeRequest {
  return {
    id: row.id,
    serverId: row.serverId,
    serverName: row.server.name,
    operation: row.operation,
    paramsJson: JSON.stringify(row.params ?? {}),
    requestedBy: row.requestedBy,
    requestedByName: row.requester.displayName,
    approvedBy: row.approvedBy,
    status: row.status,
    createdAt: row.createdAt.toISOString(),
    finishedAt: row.finishedAt?.toISOString() ?? null,
    result: row.result,
  };
}

const operationRelations = { server: { select: { name: true } }, requester: { select: { displayName: true } } } satisfies Prisma.OperationRequestInclude;

function mapOperation(row: Prisma.OperationRequestGetPayload<{ include: typeof operationRelations }>): OperationRequest {
  return {
    id: row.id,
    operationId: row.operationId,
    serverId: row.serverId,
    serverName: row.server.name,
    paramsJson: JSON.stringify(row.params ?? {}),
    planJson: JSON.stringify(row.plan ?? {}),
    requestedBy: row.requestedBy,
    requestedByName: row.requester.displayName,
    approvedBy: row.approvedBy,
    status: row.status,
    createdAt: row.createdAt.toISOString(),
    finishedAt: row.finishedAt?.toISOString() ?? null,
    result: row.result,
    justification: row.justification ?? null,
    ticket: row.ticket ?? null,
    attempts: row.attempts,
    maxAttempts: row.maxAttempts,
    requiredApprovals: row.requiredApprovals,
    approvalCount: row.approverIds.length,
    approverIds: row.approverIds,
    availableAt: row.availableAt.toISOString(),
    lastError: row.lastError ?? null,
    breakGlass: row.breakGlass,
  };
}

const operationWindowInclude = { server: { select: { name: true } } } satisfies Prisma.OperationWindowInclude;

function mapQueueOperation(row: Prisma.OperationRequestGetPayload<{ include: typeof operationRelations }>): OperationQueueRecord {
  return {
    ...mapOperation(row),
    workerId: row.workerId,
    lockedAt: row.lockedAt?.toISOString() ?? null,
  };
}

function mapOperationWindow(row: Prisma.OperationWindowGetPayload<{ include: typeof operationWindowInclude }>): OperationWindow {
  return {
    id: row.id,
    name: row.name,
    kind: row.kind,
    serverId: row.serverId,
    serverName: row.server?.name ?? null,
    startsAt: row.startsAt.toISOString(),
    endsAt: row.endsAt.toISOString(),
    createdAt: row.createdAt.toISOString(),
  };
}

function auditWhere(filter: AuditFilter): Prisma.AuditEventWhereInput {
  const createdAt: Prisma.DateTimeFilter = {};
  if (filter.from) createdAt.gte = new Date(filter.from);
  if (filter.to) createdAt.lte = new Date(filter.to);
  return {
    ...(filter.eventType ? { eventType: filter.eventType } : {}),
    ...(filter.targetType ? { targetType: filter.targetType } : {}),
    ...(filter.targetId ? { targetId: filter.targetId } : {}),
    ...(filter.from || filter.to ? { createdAt } : {}),
    ...(filter.actor ? {
      OR: [
        ...(isUuid(filter.actor) ? [{ actorId: filter.actor }] : []),
        { actor: { email: { contains: filter.actor, mode: "insensitive" as const } } },
        { actor: { displayName: { contains: filter.actor, mode: "insensitive" as const } } },
      ],
    } : {}),
  };
}

const auditInclude = { actor: { select: { email: true, displayName: true } } } satisfies Prisma.AuditEventInclude;

function mapAuditEntry(row: Prisma.AuditEventGetPayload<{ include: typeof auditInclude }>): AuditEntry {
  return {
    id: row.id,
    eventType: row.eventType,
    targetType: row.targetType,
    targetId: row.targetId,
    details: row.details,
    createdAt: row.createdAt.toISOString(),
    email: row.actor?.email ?? null,
    displayName: row.actor?.displayName ?? null,
    actorId: row.actorId,
    chainIndex: row.chainIndex,
    previousHash: row.previousHash,
    hash: row.hash,
  };
}

export class PrismaInfrastructureRepository implements InfrastructureRepository {
  async getUserById(id: string): Promise<User | null> {
    const row = await prisma.user.findUnique({ where: { id } });
    return row ? mapUser(row) : null;
  }

  async getLocalUserCredentials(email: string): Promise<LocalUserCredentials | null> {
    const row = await prisma.user.findFirst({ where: { provider: "local", email: { equals: email, mode: "insensitive" } } });
    return row ? { user: mapUser(row), passwordHash: row.passwordHash } : null;
  }

  async findUserByEmail(email: string): Promise<User | null> {
    const row = await prisma.user.findUnique({ where: { email } });
    return row ? mapUser(row) : null;
  }

  async upsertOidcUser(input: { sub: string; email: string; name: string; role: Role }): Promise<User> {
    const row = await prisma.user.upsert({
      where: { provider_subject: { provider: "oidc", subject: input.sub } },
      create: { provider: "oidc", subject: input.sub, email: input.email, displayName: input.name || input.email, role: input.role },
      update: { email: input.email, displayName: input.name || input.email, role: input.role },
    });
    return mapUser(row);
  }

  async listUsers(): Promise<User[]> {
    const rows = await prisma.user.findMany({ orderBy: { createdAt: "asc" } });
    return rows.map(mapUser);
  }

  async createLocalUser(input: { email: string; displayName: string; role: Role; passwordHash: string; allowedServerIds: string[] | null }): Promise<User | null> {
    const existing = await prisma.user.findFirst({ where: { email: { equals: input.email, mode: "insensitive" } } });
    if (existing) return null;
    try {
      const row = await prisma.user.create({
        data: {
          provider: "local",
          subject: input.email,
          email: input.email,
          displayName: input.displayName,
          role: input.role,
          passwordHash: input.passwordHash,
          allowedServerIds: input.allowedServerIds ?? [],
          allServersAllowed: input.allowedServerIds === null,
          permissionOverrides: {},
        },
      });
      return mapUser(row);
    } catch (error) {
      if (typeof error === "object" && error && "code" in error && (error as { code?: unknown }).code === "P2002") return null;
      throw error;
    }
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

  async listRolePermissions(): Promise<Array<{ role: Role; overrides: Record<string, boolean> }>> {
    const rows = await prisma.rolePermission.findMany();
    return rows.map((row) => ({ role: row.role, overrides: mapPermissionOverrides(row.overrides) }));
  }

  async getRolePermission(role: Role): Promise<Record<string, boolean> | null> {
    const row = await prisma.rolePermission.findUnique({ where: { role } });
    return row ? mapPermissionOverrides(row.overrides) : null;
  }

  async upsertRolePermission(role: Role, overrides: Record<string, boolean>): Promise<Record<string, boolean>> {
    const row = await prisma.rolePermission.upsert({
      where: { role },
      create: { role, overrides },
      update: { overrides },
    });
    return mapPermissionOverrides(row.overrides);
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

  async listServers(scope: ServerScope): Promise<PublicServer[]> {
    const rows = await prisma.server.findMany({
      where: scope.allowedServerIds === null ? undefined : { id: { in: scope.allowedServerIds } },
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

  async listActions(filter: ActionFilter): Promise<ActionRequest[]> {
    const rows = await prisma.actionRequest.findMany({
      where: {
        ...(filter.requestedBy ? { requestedBy: filter.requestedBy } : {}),
        ...(filter.allowedServerIds === null ? {} : { serverId: { in: filter.allowedServerIds } }),
      },
      include: actionRelations,
      orderBy: { createdAt: "desc" }, take: 100,
    });
    return rows.map(mapAction);
  }

  async getAction(id: string, filter: ActionFilter): Promise<ActionRequest | null> {
    const row = await prisma.actionRequest.findFirst({
      where: {
        id,
        ...(filter.requestedBy ? { requestedBy: filter.requestedBy } : {}),
        ...(filter.allowedServerIds === null ? {} : { serverId: { in: filter.allowedServerIds } }),
      },
      include: actionRelations,
    });
    return row ? mapAction(row) : null;
  }

  async decideAction(id: string, actor: ActionActor, decision: "approved" | "rejected"): Promise<ActionRequest | null> {
    return prisma.$transaction(async (transaction) => {
      const result = await transaction.actionRequest.updateMany({
        where: {
          id, status: "pending", requestedBy: { not: actor.id },
          ...(actor.allowedServerIds === null ? {} : { serverId: { in: actor.allowedServerIds } }),
        },
        data: { status: decision, approvedBy: actor.id, ...(decision === "rejected" ? { finishedAt: new Date() } : {}) },
      });
      if (!result.count) return null;
      const row = await transaction.actionRequest.findUnique({ where: { id }, include: actionRelations });
      return row ? mapAction(row) : null;
    });
  }

  async finishAction(id: string, status: Extract<ActionStatus, "succeeded" | "failed">, result: string): Promise<void> {
    await prisma.actionRequest.updateMany({ where: { id, status: "approved" }, data: { status, result, finishedAt: new Date() } });
  }

  async createFileChange(input: { serverId: string; operation: FileChangeOperation; params: Record<string, unknown>; requestedBy: User }): Promise<FileChangeRequest> {
    const row = await prisma.fileChangeRequest.create({
      data: { serverId: input.serverId, operation: input.operation, params: input.params as Prisma.InputJsonValue, requestedBy: input.requestedBy.id },
      include: fileChangeRelations,
    });
    return mapFileChange(row);
  }

  async listFileChanges(filter: FileChangeFilter): Promise<FileChangeRequest[]> {
    const rows = await prisma.fileChangeRequest.findMany({
      where: {
        ...(filter.requestedBy ? { requestedBy: filter.requestedBy } : {}),
        ...(filter.allowedServerIds === null ? {} : { serverId: { in: filter.allowedServerIds } }),
      },
      include: fileChangeRelations,
      orderBy: { createdAt: "desc" },
      take: 100,
    });
    return rows.map(mapFileChange);
  }

  async getFileChange(id: string, filter: FileChangeFilter): Promise<FileChangeRequest | null> {
    const row = await prisma.fileChangeRequest.findFirst({
      where: {
        id,
        ...(filter.requestedBy ? { requestedBy: filter.requestedBy } : {}),
        ...(filter.allowedServerIds === null ? {} : { serverId: { in: filter.allowedServerIds } }),
      },
      include: fileChangeRelations,
    });
    return row ? mapFileChange(row) : null;
  }

  async decideFileChange(id: string, actor: FileChangeActor, decision: Extract<FileChangeStatus, "approved" | "rejected">): Promise<FileChangeRequest | null> {
    return prisma.$transaction(async (transaction) => {
      const result = await transaction.fileChangeRequest.updateMany({
        where: {
          id,
          status: "pending",
          requestedBy: { not: actor.id },
          ...(actor.allowedServerIds === null ? {} : { serverId: { in: actor.allowedServerIds } }),
        },
        data: { status: decision, approvedBy: actor.id, ...(decision === "rejected" ? { finishedAt: new Date() } : {}) },
      });
      if (!result.count) return null;
      const row = await transaction.fileChangeRequest.findUnique({ where: { id }, include: fileChangeRelations });
      return row ? mapFileChange(row) : null;
    });
  }

  async finishFileChange(id: string, status: Extract<FileChangeStatus, "succeeded" | "failed">, result: string): Promise<void> {
    await prisma.fileChangeRequest.updateMany({ where: { id, status: "approved" }, data: { status, result, finishedAt: new Date() } });
  }

  async createOperation(input: { operationId: string; serverId: string; params: Record<string, unknown>; plan: Record<string, unknown>; requestedBy: User; justification?: string | null; ticket?: string | null; breakGlass?: boolean; requiredApprovals?: number }): Promise<OperationRequest> {
    const row = await prisma.operationRequest.create({
      data: {
        operationId: input.operationId,
        serverId: input.serverId,
        params: input.params as Prisma.InputJsonValue,
        plan: input.plan as Prisma.InputJsonValue,
        requestedBy: input.requestedBy.id,
        justification: input.justification ?? null,
        ticket: input.ticket ?? null,
        breakGlass: input.breakGlass === true,
        requiredApprovals: Math.max(1, Math.min(5, input.requiredApprovals ?? 1)),
        approverIds: [],
      },
      include: operationRelations,
    });
    return mapOperation(row);
  }

  async listOperationWindows(): Promise<OperationWindow[]> {
    const rows = await prisma.operationWindow.findMany({
      include: operationWindowInclude,
      orderBy: [{ startsAt: "asc" }, { createdAt: "asc" }],
      take: 500,
    });
    return rows.map(mapOperationWindow);
  }

  async createOperationWindow(input: { name: string; kind: "maintenance" | "freeze"; serverId: string | null; startsAt: Date; endsAt: Date; createdBy: string }): Promise<OperationWindow> {
    const row = await prisma.operationWindow.create({
      data: {
        name: input.name,
        kind: input.kind,
        serverId: input.serverId,
        startsAt: input.startsAt,
        endsAt: input.endsAt,
        createdBy: input.createdBy,
      },
      include: operationWindowInclude,
    });
    return mapOperationWindow(row);
  }

  async deleteOperationWindow(id: string): Promise<boolean> {
    const result = await prisma.operationWindow.deleteMany({ where: { id } });
    return result.count > 0;
  }

  async listOperations(filter: ActionFilter): Promise<OperationRequest[]> {
    const rows = await prisma.operationRequest.findMany({
      where: {
        ...(filter.requestedBy ? { requestedBy: filter.requestedBy } : {}),
        ...(filter.allowedServerIds === null ? {} : { serverId: { in: filter.allowedServerIds } }),
      },
      include: operationRelations,
      orderBy: { createdAt: "desc" },
      take: 100,
    });
    return rows.map(mapOperation);
  }

  async getOperation(id: string, filter: ActionFilter): Promise<OperationRequest | null> {
    const row = await prisma.operationRequest.findFirst({
      where: {
        id,
        ...(filter.requestedBy ? { requestedBy: filter.requestedBy } : {}),
        ...(filter.allowedServerIds === null ? {} : { serverId: { in: filter.allowedServerIds } }),
      },
      include: operationRelations,
    });
    return row ? mapOperation(row) : null;
  }

  async decideOperation(id: string, actor: ActionActor, decision: Extract<OperationStatus, "approved" | "rejected">, options?: { maxAttempts?: number }): Promise<OperationRequest | null> {
    return prisma.$transaction(async (transaction) => {
      await transaction.$queryRaw`SELECT id FROM operation_requests WHERE id = ${id}::uuid FOR UPDATE`;
      const current = await transaction.operationRequest.findUnique({ where: { id }, include: operationRelations });
      if (!current || current.status !== "pending" || current.requestedBy === actor.id) return null;
      if (actor.allowedServerIds !== null && !actor.allowedServerIds.includes(current.serverId)) return null;
      if (decision === "rejected") {
        const rejected = await transaction.operationRequest.update({
          where: { id },
          data: { status: "rejected", approvedBy: actor.id, finishedAt: new Date(), result: "Rechazada" },
          include: operationRelations,
        });
        return mapOperation(rejected);
      }
      if (current.approverIds.includes(actor.id)) return null;
      const approverIds = [...current.approverIds, actor.id];
      const requiredApprovals = Math.max(1, Math.min(5, current.requiredApprovals));
      const approved = approverIds.length >= requiredApprovals;
      const updated = await transaction.operationRequest.update({
        where: { id },
        data: approved
          ? {
            status: "queued",
            approvedBy: actor.id,
            approverIds,
            attempts: 0,
            maxAttempts: Math.max(1, Math.min(10, options?.maxAttempts ?? 1)),
            availableAt: new Date(),
            lockedAt: null,
            workerId: null,
            lastError: null,
            result: null,
            finishedAt: null,
          }
          : { status: "pending", approvedBy: actor.id, approverIds, result: null },
        include: operationRelations,
      });
      return mapOperation(updated);
    });
  }

  async cancelOperation(id: string, actor: ActionActor, allowAnyRequester: boolean): Promise<OperationRequest | null> {
    const result = await prisma.operationRequest.updateMany({
      where: {
        id,
        status: { in: ["pending", "queued"] },
        ...(allowAnyRequester ? {} : { requestedBy: actor.id }),
        ...(actor.allowedServerIds === null ? {} : { serverId: { in: actor.allowedServerIds } }),
      },
      data: { status: "cancelled", finishedAt: new Date(), result: "Cancelada" },
    });
    if (!result.count) return null;
    const row = await prisma.operationRequest.findUnique({ where: { id }, include: operationRelations });
    return row ? mapOperation(row) : null;
  }

  async transaction<T>(work: (tx: OperationQueueTransaction) => Promise<T>): Promise<T> {
    return prisma.$transaction((transaction) => work(this.queueTransaction(transaction)));
  }

  async claimTransaction(work: (tx: OperationQueueTransaction) => Promise<OperationQueueRecord | null>): Promise<OperationQueueRecord | null> {
    try {
      return await prisma.$transaction((transaction) => work(this.queueTransaction(transaction)));
    } catch (error) {
      if (isUniqueViolation(error)) return null;
      throw error;
    }
  }

  private queueTransaction(transaction: Prisma.TransactionClient): OperationQueueTransaction {
    return {
      findClaimCandidates: async (now, limit) => {
        const candidates = await transaction.$queryRaw<Array<{ id: string }>>`
          SELECT o.id
          FROM operation_requests o
          WHERE o.status = 'queued'::"OperationStatus"
            AND o.available_at <= ${now}
          ORDER BY o.available_at ASC, o.created_at ASC
          FOR UPDATE SKIP LOCKED
          LIMIT ${limit}
        `;
        if (!candidates.length) return [];
        const rows = await transaction.operationRequest.findMany({
          where: { id: { in: candidates.map((candidate) => candidate.id) } },
          include: operationRelations,
        });
        const byId = new Map(rows.map((row) => [row.id, mapQueueOperation(row)]));
        return candidates.flatMap((candidate) => {
          const record = byId.get(candidate.id);
          return record ? [record] : [];
        });
      },
      tryLockServer: async (serverId) => {
        const lock = await transaction.$queryRaw<Array<{ locked: boolean }>>`
          SELECT pg_try_advisory_xact_lock(hashtext(${`operation-server:${serverId}`})) AS locked
        `;
        return lock[0]?.locked === true;
      },
      hasRunningOperation: async (serverId) => {
        const running = await transaction.operationRequest.findFirst({
          where: { serverId, status: "running" },
          select: { id: true },
        });
        return running !== null;
      },
      updateOperation: async (where, data) => {
        const updated = await transaction.operationRequest.updateMany({
          where: {
            id: where.id,
            ...(where.status !== undefined ? { status: where.status } : {}),
            ...("workerId" in where ? { workerId: where.workerId } : {}),
            ...("lockedAt" in where ? { lockedAt: where.lockedAt } : {}),
          },
          data: {
            ...(data.status !== undefined ? { status: data.status } : {}),
            ...("workerId" in data ? { workerId: data.workerId } : {}),
            ...("lockedAt" in data ? { lockedAt: data.lockedAt } : {}),
            ...(data.availableAt !== undefined ? { availableAt: data.availableAt } : {}),
            ...(data.attempts !== undefined ? { attempts: data.attempts } : {}),
            ...("lastError" in data ? { lastError: data.lastError } : {}),
            ...("result" in data ? { result: data.result } : {}),
            ...("finishedAt" in data ? { finishedAt: data.finishedAt } : {}),
          },
        });
        if (!updated.count) return null;
        const row = await transaction.operationRequest.findUnique({ where: { id: where.id }, include: operationRelations });
        return row ? mapQueueOperation(row) : null;
      },
      findStaleRunning: async (cutoff, limit) => {
        const rows = await transaction.operationRequest.findMany({
          where: { status: "running", lockedAt: { lt: cutoff } },
          orderBy: { lockedAt: "asc" },
          take: limit,
          include: operationRelations,
        });
        return rows.map(mapQueueOperation);
      },
    };
  }

  async addAudit(actorId: string | null, eventType: string, targetType?: string, targetId?: string, details: AuditDetails = {}): Promise<void> {
    const createdAt = new Date();
    await prisma.$transaction(async (transaction) => {
      await transaction.$executeRaw`SELECT pg_advisory_xact_lock(74821931)`;
      const previous = await transaction.auditEvent.findFirst({
        where: { hash: { not: null } },
        orderBy: { chainIndex: { sort: "desc", nulls: "last" } },
        select: { chainIndex: true, hash: true },
      });
      const chainIndex = (previous?.chainIndex ?? 0) + 1;
      const previousHash = previous?.hash ?? AUDIT_GENESIS_HASH;
      const normalizedTargetType = targetType ?? null;
      const normalizedTargetId = targetId ?? null;
      const hash = computeAuditHash({
        chainIndex,
        previousHash,
        actorId,
        eventType,
        targetType: normalizedTargetType,
        targetId: normalizedTargetId,
        details,
        createdAt,
      });
      await transaction.auditEvent.create({
        data: {
          actorId, eventType, targetType: normalizedTargetType, targetId: normalizedTargetId, details, createdAt,
          chainIndex, previousHash, hash,
        },
      });
    });
  }

  async listAudit(limit = 100, filter: AuditFilter = {}): Promise<AuditEntry[]> {
    const rows = await prisma.auditEvent.findMany({
      where: auditWhere(filter), include: auditInclude, orderBy: { createdAt: "desc" }, take: limit,
    });
    return rows.map(mapAuditEntry);
  }

  async listAuditForExport(filter: AuditFilter = {}, limit = 5000): Promise<AuditEntry[]> {
    const rows = await prisma.auditEvent.findMany({
      where: auditWhere(filter), include: auditInclude, orderBy: { createdAt: "asc" }, take: Math.min(Math.max(limit, 1), 50000),
    });
    return rows.map(mapAuditEntry);
  }

  async createApiToken(userId: string, tokenHash: string, label: string) {
    const row = await prisma.apiToken.create({ data: { userId, tokenHash, label } });
    return { id: row.id, label: row.label, createdAt: row.createdAt.toISOString() };
  }

  async findApiToken(tokenHash: string): Promise<ApiTokenOwner | null> {
    const row = await prisma.apiToken.findFirst({ where: { tokenHash }, include: { user: true } });
    return row ? { id: row.id, user: mapUser(row.user) } : null;
  }

  async touchApiToken(id: string): Promise<boolean> {
    const result = await prisma.apiToken.updateMany({ where: { id }, data: { lastUsedAt: new Date() } });
    return result.count > 0;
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
