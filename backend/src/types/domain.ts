export type * from "@infraops/contracts";
import type { PublicServer, ServerLocation } from "@infraops/contracts";

export interface ServerRecord extends Omit<PublicServer, "credentialConfigured"> {
  credentialCiphertext: string;
}

export interface ServerCredentials {
  username: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
  hostFingerprint?: string;
}

export type OperationStatus = "pending" | "approved" | "queued" | "running" | "rejected" | "succeeded" | "failed" | "cancelled";

export interface OperationRequest {
  id: string;
  operationId: string;
  serverId: string;
  serverName: string;
  paramsJson: string;
  planJson: string;
  requestedBy: string;
  requestedByName: string;
  approvedBy: string | null;
  status: OperationStatus;
  createdAt: string;
  finishedAt: string | null;
  result: string | null;
  justification: string | null;
  ticket: string | null;
  attempts: number;
  maxAttempts: number;
  requiredApprovals: number;
  approvalCount: number;
  approverIds: string[];
  availableAt: string;
  lastError: string | null;
  breakGlass: boolean;
}

export type OperationWindowKind = "maintenance" | "freeze";

export interface OperationWindow {
  id: string;
  name: string;
  kind: OperationWindowKind;
  serverId: string | null;
  serverName: string | null;
  startsAt: string;
  endsAt: string;
  createdAt: string;
}

export interface ServerRegistrationInput extends Pick<PublicServer, "name" | "host" | "os" | "connector" | "port"> {
  credentials: ServerCredentials;
  tags?: string[];
  location?: ServerLocation;
  fileRoots?: string[];
}

export interface ServerStorageInput extends Pick<PublicServer, "name" | "host" | "os" | "connector" | "port" | "tags" | "location"> {
  credentialCiphertext: string;
  fileRoots: string[];
}
