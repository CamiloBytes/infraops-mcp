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

export interface SystemInfo {
  hostname: string;
  os: string;
  kernel: string;
  architecture: string;
  uptime: string;
  loadAverage: string;
  cpuCount: number | null;
  memory: string;
}

export interface ListeningPort {
  protocol: "tcp";
  address: string;
  port: number;
  process: string | null;
  pid: number | null;
}

export interface PortProcessInfo {
  port: number;
  protocol: "tcp";
  address: string;
  process: string | null;
  pid: number | null;
  user: string | null;
  command: string | null;
  workingDirectory: string | null;
}

export interface ProcessInfo {
  user: string | null;
  pid: number;
  cpuPercent: number | null;
  memoryPercent: number | null;
  memoryMb: number | null;
  name: string;
  command: string | null;
}

export type ProcessSort = "cpu" | "memory";

export interface ProcessQuery {
  limit?: number;
  sortBy?: ProcessSort;
  filter?: string;
}

export interface DiskUsageEntry {
  filesystem: string;
  mountPoint: string;
  size: string;
  used: string;
  available: string;
  usePercent: string;
}

export interface SystemUser {
  username: string;
  uid: number | null;
  home: string | null;
  shell: string | null;
  enabled: boolean | null;
  description: string | null;
}

export interface SystemGroup {
  name: string;
  gid: number | null;
}

export interface SystemAccounts {
  users: SystemUser[];
  groups: SystemGroup[];
}

export interface NetworkInterfaceInfo {
  name: string;
  family: "ipv4" | "ipv6";
  address: string;
}

export interface NetworkInfo {
  interfaces: NetworkInterfaceInfo[];
  routes: string[];
  dnsServers: string[];
}

export interface ServerConnector {
  checkConnection(server: ServerRecord, credentials: ServerCredentials): Promise<void>;
  health(server: ServerRecord, credentials: ServerCredentials): Promise<HealthSnapshot>;
  listServices(server: ServerRecord, credentials: ServerCredentials): Promise<ServiceInfo[]>;
  changeService(server: ServerRecord, credentials: ServerCredentials, serviceName: string, action: ServiceAction): Promise<string>;
}

export interface ServerDiagnosticsConnector {
  systemInfo(server: ServerRecord, credentials: ServerCredentials): Promise<SystemInfo>;
  listeningPorts(server: ServerRecord, credentials: ServerCredentials): Promise<ListeningPort[]>;
  processByPort(server: ServerRecord, credentials: ServerCredentials, port: number): Promise<PortProcessInfo | null>;
  listProcesses(server: ServerRecord, credentials: ServerCredentials, options?: ProcessQuery): Promise<ProcessInfo[]>;
  diskUsage(server: ServerRecord, credentials: ServerCredentials): Promise<DiskUsageEntry[]>;
  systemUsers(server: ServerRecord, credentials: ServerCredentials): Promise<SystemAccounts>;
  networkInfo(server: ServerRecord, credentials: ServerCredentials): Promise<NetworkInfo>;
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
