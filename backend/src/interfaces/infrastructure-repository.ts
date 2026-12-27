import type { ActionRequest, ActionStatus, AuditEvent, FileChangeOperation, FileChangeRequest, FileChangeStatus, OperationRequest, OperationStatus, OperationWindow, OperationWindowKind, PublicServer, Role, ServerRecord, ServiceAction, User } from "../types/domain.js";
import type { ServerStorageInput } from "../types/domain.js";

export type AuditDetails = Record<string, string | number | boolean | null>;
export type AuditEntry = Omit<AuditEvent, "detailsJson"> & {
  details: unknown;
  actorId?: string | null;
  chainIndex?: number | null;
  previousHash?: string | null;
  hash?: string | null;
};

export interface AuditFilter {
  eventType?: string;
  actor?: string;
  targetType?: string;
  targetId?: string;
  from?: string;
  to?: string;
}

export interface ServerScope {
  allowedServerIds: string[] | null;
}

export interface ActionFilter extends ServerScope {
  requestedBy?: string;
}

export interface ActionActor extends ServerScope {
  id: string;
}

export type FileChangeFilter = ActionFilter;
export type FileChangeActor = ActionActor;

export interface LocalUserCredentials {
  user: User;
  passwordHash: string | null;
}

export interface ApiTokenOwner {
  id: string;
  user: User;
}

export interface InfrastructureRepository {
  getLocalUserCredentials(email: string): Promise<LocalUserCredentials | null>;
  findUserByEmail(email: string): Promise<User | null>;
  upsertOidcUser(input: { sub: string; email: string; name: string; role: Role }): Promise<User>;
  getUserById(id: string): Promise<User | null>;
  listUsers(): Promise<User[]>;
  updateUserPolicy(id: string, role: Role, allowedServerIds: string[] | null, permissionOverrides: Record<string, boolean>): Promise<User | null>;
  listRolePermissions(): Promise<Array<{ role: Role; overrides: Record<string, boolean> }>>;
  getRolePermission(role: Role): Promise<Record<string, boolean> | null>;
  upsertRolePermission(role: Role, overrides: Record<string, boolean>): Promise<Record<string, boolean>>;
  insertServer(input: ServerStorageInput): Promise<PublicServer>;
  updateServer(id: string, input: ServerStorageInput): Promise<PublicServer | null>;
  getServer(id: string): Promise<ServerRecord | null>;
  listServers(scope: ServerScope): Promise<PublicServer[]>;
  deleteServer(id: string): Promise<boolean>;
  createAction(input: { serverId: string; serviceName: string; action: ServiceAction; requestedBy: User }): Promise<ActionRequest>;
  listActions(filter: ActionFilter): Promise<ActionRequest[]>;
  getAction(id: string, filter: ActionFilter): Promise<ActionRequest | null>;
  decideAction(id: string, actor: ActionActor, decision: "approved" | "rejected"): Promise<ActionRequest | null>;
  finishAction(id: string, status: Extract<ActionStatus, "succeeded" | "failed">, result: string): Promise<void>;
  createFileChange(input: { serverId: string; operation: FileChangeOperation; params: Record<string, unknown>; requestedBy: User }): Promise<FileChangeRequest>;
  listFileChanges(filter: FileChangeFilter): Promise<FileChangeRequest[]>;
  getFileChange(id: string, filter: FileChangeFilter): Promise<FileChangeRequest | null>;
  decideFileChange(id: string, actor: FileChangeActor, decision: Extract<FileChangeStatus, "approved" | "rejected">): Promise<FileChangeRequest | null>;
  finishFileChange(id: string, status: Extract<FileChangeStatus, "succeeded" | "failed">, result: string): Promise<void>;
  addAudit(actorId: string | null, eventType: string, targetType?: string, targetId?: string, details?: AuditDetails): Promise<void>;
  listAudit(limit?: number, filter?: AuditFilter): Promise<AuditEntry[]>;
  listAuditForExport?(filter?: AuditFilter, limit?: number): Promise<AuditEntry[]>;
  createOperation(input: { operationId: string; serverId: string; params: Record<string, unknown>; plan: Record<string, unknown>; requestedBy: User; justification?: string | null; ticket?: string | null; breakGlass?: boolean }): Promise<OperationRequest>;
  listOperationWindows(): Promise<OperationWindow[]>;
  createOperationWindow(input: { name: string; kind: OperationWindowKind; serverId: string | null; startsAt: Date; endsAt: Date; createdBy: string }): Promise<OperationWindow>;
  deleteOperationWindow(id: string): Promise<boolean>;
  listOperations(filter: ActionFilter): Promise<OperationRequest[]>;
  getOperation(id: string, filter: ActionFilter): Promise<OperationRequest | null>;
  decideOperation(id: string, actor: ActionActor, decision: Extract<OperationStatus, "approved" | "rejected">, options?: { maxAttempts?: number }): Promise<OperationRequest | null>;
  cancelOperation(id: string, actor: ActionActor, allowAnyRequester: boolean): Promise<OperationRequest | null>;
  claimOperation(workerId: string, now: Date): Promise<OperationRequest | null>;
  extendOperationLease?(id: string, workerId: string, now: Date): Promise<boolean>;
  recoverStaleOperations(now: Date, cutoff: Date): Promise<OperationRequest[]>;
  requeueOperation(id: string, workerId: string, availableAt: Date, error: string): Promise<boolean>;
  finishOperation(id: string, workerId: string, status: Extract<OperationStatus, "succeeded" | "failed">, result: string, lastError?: string | null): Promise<boolean>;
  createApiToken(userId: string, tokenHash: string, label: string): Promise<{ id: string; label: string; createdAt: string }>;
  findApiToken(tokenHash: string): Promise<ApiTokenOwner | null>;
  touchApiToken(id: string): Promise<boolean>;
  listApiTokens(userId: string): Promise<Array<{ id: string; label: string; createdAt: string; lastUsedAt: string | null }>>;
  revokeApiToken(userId: string, tokenId: string): Promise<boolean>;
}
