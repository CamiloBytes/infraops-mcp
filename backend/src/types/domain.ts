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
