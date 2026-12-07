import type { ActionRequest, ActionStatus, AuditEvent, ConnectorType, OsType, PublicServer, Role, ServerRecord, ServiceAction, User } from "../types/domain.js";
import type { ServerStorageInput } from "../types/domain.js";

export type AuditDetails = Record<string, string | number | boolean | null>;
export type AuditEntry = Omit<AuditEvent, "detailsJson"> & { details: unknown };

export interface InfrastructureRepository {
  verifyLocalUser(email: string, password: string): Promise<User | null>;
  getUserById(id: string): Promise<User | null>;
  findOrCreateOidcUser(input: { sub: string; email: string; name: string; groups: string[] }): Promise<User>;
  listUsers(): Promise<User[]>;
  updateUserPolicy(id: string, role: Role, allowedServerIds: string[] | null, permissionOverrides: Record<string, boolean>): Promise<User | null>;
  insertServer(input: ServerStorageInput): Promise<PublicServer>;
  updateServer(id: string, input: ServerStorageInput): Promise<PublicServer | null>;
  getServer(id: string): Promise<ServerRecord | null>;
  listServers(user: User): Promise<PublicServer[]>;
  deleteServer(id: string): Promise<boolean>;
  createAction(input: { serverId: string; serviceName: string; action: ServiceAction; requestedBy: User }): Promise<ActionRequest>;
  listActions(user: User): Promise<ActionRequest[]>;
  getAction(id: string, user: User): Promise<ActionRequest | null>;
  decideAction(id: string, approver: User, decision: "approved" | "rejected"): Promise<ActionRequest | null>;
  finishAction(id: string, status: Extract<ActionStatus, "succeeded" | "failed">, result: string): Promise<void>;
  addAudit(actorId: string | null, eventType: string, targetType?: string, targetId?: string, details?: AuditDetails): Promise<void>;
  listAudit(limit?: number): Promise<AuditEntry[]>;
  createApiToken(userId: string, tokenHash: string, label: string): Promise<{ id: string; label: string; createdAt: string }>;
  verifyApiToken(tokenHash: string): Promise<User | null>;
  listApiTokens(userId: string): Promise<Array<{ id: string; label: string; createdAt: string; lastUsedAt: string | null }>>;
  revokeApiToken(userId: string, tokenId: string): Promise<boolean>;
}
