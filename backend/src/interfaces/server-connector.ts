import type { HealthSnapshot, ServerRecord, ServerCredentials, ServiceAction, ServiceInfo } from "../types/domain.js";

export const adminCommandIds = [
  "hostname",
  "uptime",
  "disk_usage",
  "memory_usage",
  "nginx_status",
  "nginx_test",
  "nginx_start",
  "nginx_reload",
  "nginx_restart",
] as const;

export type AdminCommandId = (typeof adminCommandIds)[number];

export interface RemoteFileSummary {
  fileName: string;
  size: number;
  modifiedAt: string;
}

export interface ServerConnector {
  checkConnection(server: ServerRecord, credentials: ServerCredentials): Promise<void>;
  health(server: ServerRecord, credentials: ServerCredentials): Promise<HealthSnapshot>;
  listServices(server: ServerRecord, credentials: ServerCredentials): Promise<ServiceInfo[]>;
  changeService(server: ServerRecord, credentials: ServerCredentials, serviceName: string, action: ServiceAction): Promise<string>;
}

export interface ServerAdminConnector {
  listFiles(server: ServerRecord, credentials: ServerCredentials): Promise<RemoteFileSummary[]>;
  downloadFile(server: ServerRecord, credentials: ServerCredentials, fileName: string): Promise<Buffer>;
  writeIndexFile(server: ServerRecord, credentials: ServerCredentials, content: Buffer): Promise<void>;
  runAdminCommand(server: ServerRecord, credentials: ServerCredentials, command: AdminCommandId): Promise<string>;
}

export interface TerminalHandle {
  write(data: string): void;
  resize(cols: number, rows: number): void;
  close(): void;
}

export interface ServerTerminalConnector {
  openTerminal(
    server: ServerRecord,
    credentials: ServerCredentials,
    onData: (data: string) => void,
    onClose: () => void,
  ): Promise<TerminalHandle>;
}

export type ConnectorRegistry = Record<ServerRecord["connector"], ServerConnector>;
