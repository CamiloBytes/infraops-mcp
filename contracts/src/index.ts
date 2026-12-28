export const roles = ["root", "admin", "operator", "reader"] as const;
export type Role = (typeof roles)[number];
export type OsType = "linux" | "windows";
export type ConnectorType = "ssh" | "winrm";
export type ServerLocation = "on_premise" | "aws" | "azure";

export interface User {
  id: string;
  email: string;
  displayName: string;
  role: Role;
  provider: "local" | "oidc";
  allowedServerIds: string[] | null;
  permissionOverrides: Record<string, boolean>;
}

export interface PublicServer {
  id: string;
  name: string;
  host: string;
  os: OsType;
  connector: ConnectorType;
  location: ServerLocation;
  port: number;
  tags: string[];
  fileRoots: string[];
  createdAt: string;
  credentialConfigured: boolean;
}

export type ServiceAction = "start" | "stop" | "restart";
export type ActionStatus = "pending" | "approved" | "rejected" | "succeeded" | "failed";
export type FileChangeOperation = "create_folder" | "create_shared_folder" | "set_permissions" | "write_text_file" | "copy_path" | "move_path" | "delete_path";
export type FileChangeStatus = ActionStatus;
export type OperationStatus = "pending" | "approved" | "queued" | "running" | "rejected" | "succeeded" | "failed" | "cancelled";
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

export interface OperationParamsProperty {
  type: "string" | "boolean" | "number" | "integer" | "object" | "array";
  enum?: string[];
  minLength?: number;
  maxLength?: number;
  pattern?: string;
  items?: OperationParamsProperty;
  minItems?: number;
  maxItems?: number;
  minimum?: number;
  maximum?: number;
  default?: number;
  writeOnly?: boolean;
  format?: string;
}

export interface OperationParamsSchema {
  type: "object";
  properties: Record<string, OperationParamsProperty>;
  required?: string[];
  additionalProperties?: boolean;
}

export interface OperationCatalogEntry {
  id: string;
  version: number;
  title: string;
  description: string;
  os: OsType;
  connector: ConnectorType;
  permission: string;
  risk: "read" | "change_reversible" | "change_critical";
  requiresApproval: boolean;
  supportsDryRun: boolean;
  timeoutMs: number;
  maxAttempts: number;
  supportsRollback: boolean;
  requiredApprovals: number;
  maxOutputBytes: number;
  idempotent: boolean;
  warnings: string[];
  examples: Record<string, unknown>[];
  allowed: boolean;
  paramsSchema: OperationParamsSchema;
}

export type CloudProvider = "aws" | "azure";
export type CloudAction = "start" | "stop" | "restart";
export type CloudActionStatus = "pending" | "executing" | "submitted" | "rejected" | "succeeded" | "failed" | "unknown";
export interface CloudConnection {
  id: string;
  name: string;
  provider: CloudProvider;
  scopeId: string;
  regions: string[];
}

export interface CloudConnectionInput {
  name: string;
  provider: CloudProvider;
  scopeId: string;
  regions: string[];
  authMode: "runtime" | "profile" | "keys" | "managed" | "workload" | "secret" | "cli";
  profile?: string;
  accessKeyId?: string;
  secretAccessKey?: string;
  sessionToken?: string;
  tenantId?: string;
  clientId?: string;
  clientSecret?: string;
}
export interface DiscoveredInstance {
  resourceId: string;
  name: string;
  region: string;
  state: string;
  os: string;
}
export interface CloudInstance extends DiscoveredInstance {
  id: string;
  connectionId: string;
  provider: CloudProvider;
  scopeId: string;
  syncedAt: string;
}
export interface CloudActionRequest {
  id: string;
  instanceId: string;
  instanceName: string;
  provider: CloudProvider;
  action: CloudAction;
  status: CloudActionStatus;
  requestedBy: string;
  requestedByName: string;
  approvedBy: string | null;
  createdAt: string;
  approvedAt: string | null;
  finishedAt: string | null;
  result: string | null;
}

export interface ActionRequest {
  id: string;
  serverId: string;
  serverName: string;
  serviceName: string;
  action: ServiceAction;
  requestedBy: string;
  requestedByName: string;
  approvedBy: string | null;
  status: ActionStatus;
  createdAt: string;
  finishedAt: string | null;
  result: string | null;
}

export interface FileChangeRequest {
  id: string;
  serverId: string;
  serverName: string;
  operation: FileChangeOperation;
  paramsJson: string;
  requestedBy: string;
  requestedByName: string;
  approvedBy: string | null;
  status: FileChangeStatus;
  createdAt: string;
  finishedAt: string | null;
  result: string | null;
}

export interface HealthSnapshot {
  hostname: string;
  os: string;
  uptime: string;
  cpuLoad: string;
  memory: string;
  disk: string;
}

export interface ServiceInfo {
  name: string;
  state: string;
  description?: string;
  enabled?: boolean | null;
  startupType?: string | null;
  pid?: number | null;
  memoryMb?: number | null;
}

export type PublicUser = Omit<User, "permissionOverrides"> & {
  permissionOverridesJson: string;
  rolePermissions?: Record<string, boolean>;
};
export type ConnectionCheck = { connected: boolean; message: string };
export type ApiToken = { id: string; label: string; createdAt: string; lastUsedAt: string | null };
export type AuditEvent = {
  id: string;
  eventType: string;
  targetType: string | null;
  targetId: string | null;
  detailsJson: string;
  createdAt: string;
  email: string | null;
  displayName: string | null;
};

export const allPermissions = [
  "servers:read",
  "servers:write",
  "servers:health",
  "servers:exec",
  "servers:terminal",
  "servers:connect",
  "servers:diagnostics:read",
  "servers:files:read",
  "servers:files:write",
  "servers:shares:manage",
  "servers:inventory:read",
  "services:read",
  "users:read",
  "users:write",
  "actions:request",
  "actions:approve",
  "audit:read",
  "cloud:read",
  "cloud:discover",
  "cloud:import",
  "cloud:request",
  "cloud:approve",
  "cloud:configure",
  "settings:manage",
  "permissions:manage",
] as const;

export type Permission = (typeof allPermissions)[number];

export const criticalPermissions: readonly Permission[] = ["settings:manage", "permissions:manage"];

export const defaultRolePermissions: Record<Role, readonly string[]> = {
  root: ["*"],
  admin: ["servers:read", "servers:write", "servers:health", "servers:exec", "servers:terminal", "services:read", "servers:connect", "servers:diagnostics:read", "servers:files:read", "servers:files:write", "servers:shares:manage", "servers:inventory:read", "users:read", "users:write", "actions:request", "actions:approve", "audit:read", "cloud:read", "cloud:discover", "cloud:import", "cloud:request", "cloud:approve", "cloud:configure", "settings:manage", "permissions:manage"],
  operator: ["servers:read", "servers:health", "services:read", "servers:connect", "servers:diagnostics:read", "servers:files:read", "servers:inventory:read", "actions:request", "cloud:read", "cloud:request"],
  reader: ["servers:read", "servers:health", "services:read", "servers:connect", "cloud:read"],
};

/** Permiso por defecto del rol, sin sobrescrituras. */
export function defaultPermissionFor(role: Role, permission: string): boolean {
  const permissions = defaultRolePermissions[role];
  return permissions.includes("*") || permissions.includes(permission);
}

/**
 * Resuelve un permiso con precedencia: override de usuario → override de rol → defecto del rol.
 * `servers:read` actúa como permiso base para `servers:health`, `services:read` y `servers:connect`.
 */
export function hasPermission(
  role: Role,
  overrides: Record<string, boolean>,
  permission: string,
  roleOverrides: Record<string, boolean> = {},
): boolean {
  const derivedFromRead = ["servers:health", "services:read", "servers:connect"];
  const resolve = (source: Record<string, boolean>): boolean | undefined => {
    if (Object.hasOwn(source, permission)) return source[permission];
    if (derivedFromRead.includes(permission) && Object.hasOwn(source, "servers:read")) return source["servers:read"];
    return undefined;
  };
  const fromUser = resolve(overrides);
  if (fromUser !== undefined) return fromUser;
  const fromRole = resolve(roleOverrides);
  if (fromRole !== undefined) return fromRole;
  return defaultPermissionFor(role, permission);
}

export function safeReturnPath(value: unknown): string {
  if (typeof value !== "string" || !/^\/(?!\/)[^\\\s]*$/.test(value)) return "/";
  const path = new URL(value, "https://infraops.invalid");
  if (path.pathname.startsWith("//")) return "/";
  if (!/^\/(?:servidores(?:\/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})?|nube|aprobaciones|usuarios|auditoria|configuracion(?:\/(?:certificados|roles|permisos))?|acceso-mcp)?\/?$/i.test(path.pathname)) return "/";
  return path.pathname + path.search + path.hash;
}
