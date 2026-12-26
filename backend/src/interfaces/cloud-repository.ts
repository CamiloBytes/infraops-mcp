import type { CloudAction, CloudActionRequest, CloudActionStatus, CloudConnection, CloudInstance, DiscoveredInstance } from "@infraops/contracts";
import type { AuditDetails, ServerScope } from "./infrastructure-repository.js";

export interface CloudRequestFilter extends ServerScope {
  requestedBy?: string;
}

export interface CloudActionActor extends ServerScope {
  id: string;
}

export interface CloudAuditSpec {
  eventType: string;
  targetType: string;
  details?: AuditDetails;
}

export interface CloudRepository {
  listInstances(scope: ServerScope): Promise<CloudInstance[]>;
  getInstance(id: string): Promise<CloudInstance | null>;
  importInstance(connection: CloudConnection, instance: DiscoveredInstance, actorId: string, audit: CloudAuditSpec): Promise<CloudInstance>;
  refreshInstance(id: string, instance: DiscoveredInstance): Promise<CloudInstance>;
  createRequest(instanceId: string, action: CloudAction, actor: CloudActionActor, audit: CloudAuditSpec): Promise<CloudActionRequest>;
  listRequests(filter: CloudRequestFilter): Promise<CloudActionRequest[]>;
  getRequest(id: string): Promise<CloudActionRequest | null>;
  claimRequest(id: string, actor: CloudActionActor, decision: "executing" | "rejected", audit: CloudAuditSpec): Promise<CloudActionRequest | null>;
  finishRequest(id: string, actorId: string, expected: CloudActionStatus[], status: CloudActionStatus, result: string, audit: CloudAuditSpec): Promise<CloudActionRequest | null>;
}
