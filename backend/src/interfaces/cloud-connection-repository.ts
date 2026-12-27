import type { CloudAuditSpec } from "./cloud-repository.js";

export interface StoredCloudConnection {
  id: string;
  profileCiphertext: string;
}

export interface CloudConnectionRepository {
  list(): Promise<StoredCloudConnection[]>;
  get(id: string): Promise<StoredCloudConnection | null>;
  create(input: StoredCloudConnection, actorId: string, audit: CloudAuditSpec): Promise<void>;
}
