import type { CloudAction, CloudActionRequest, CloudActionStatus, CloudConnection, CloudInstance, DiscoveredInstance, User } from "@infraops/contracts";

export interface CloudRepository {
  listInstances(user: User): Promise<CloudInstance[]>;
  getInstance(id: string): Promise<CloudInstance | null>;
  importInstance(connection: CloudConnection, instance: DiscoveredInstance, actorId: string): Promise<CloudInstance>;
  refreshInstance(id: string, instance: DiscoveredInstance): Promise<CloudInstance>;
  createRequest(instanceId: string, action: CloudAction, actor: User): Promise<CloudActionRequest>;
  listRequests(user: User): Promise<CloudActionRequest[]>;
  getRequest(id: string): Promise<CloudActionRequest | null>;
  claimRequest(id: string, actor: User, decision: "executing" | "rejected"): Promise<CloudActionRequest | null>;
  finishRequest(id: string, actorId: string, expected: CloudActionStatus[], status: CloudActionStatus, result: string): Promise<CloudActionRequest | null>;
}
