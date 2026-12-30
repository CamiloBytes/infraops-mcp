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

export interface OperationPreview {
  dryRun: true;
  operationId: string;
  version: number;
  title: string;
  risk: OperationCatalogEntry["risk"];
  summary: string;
  target: string;
  before: unknown;
  requested: unknown;
  impact: { before: unknown; requested: unknown };
  warnings: string[];
  requiredApprovals: number;
  supportsRollback: boolean;
  maxOutputBytes: number;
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

export interface WebRootsInfo {
  serverId: string;
  name: string;
  os: OsType;
  connector: ConnectorType;
  separator: "/" | "\\";
  configuredRoots: string[];
  roots: string[];
  defaultRoots: string[];
  usesDefaults: boolean;
}

export type IisPublishTargetKind = "site" | "application" | "virtual_directory";

export interface IisPublishTarget {
  kind: IisPublishTargetKind;
  siteName: string;
  targetPath: string;
  physicalPath: string;
  state: string | null;
  applicationPool: string | null;
}

export interface IisPublishExcludedTarget {
  kind: string;
  siteName: string;
  targetPath: string;
  physicalPath: string | null;
  reason: string;
}

export interface IisPublishTargetsInfo {
  supported: boolean;
  serverId: string;
  targets: IisPublishTarget[];
  excluded: IisPublishExcludedTarget[];
}

export interface WebPageResult {
  serverId: string;
  root: string;
  directory: string;
  fileName: string;
  path: string;
  bytesWritten: number;
  deployed: true;
  kind?: IisPublishTargetKind;
  siteName?: string;
  targetPath?: string;
  siteState?: string | null;
  applicationPool?: string | null;
  physicalPath?: string;
}

export interface WebPageDestination {
  directory: string;
  path: string;
  fileName: string;
  subfolderError: string | null;
}

/**
 * Calcula la carpeta y archivo destino de una página web a partir de la base
 * permitida (raíz de fileRoots o physicalPath IIS). Compartido por backend y
 * panel para que la vista previa use exactamente la misma unión de rutas.
 */
export function buildWebPageDestination(input: {
  os: OsType;
  basePath: string;
  subfolder?: string;
  fileName?: string;
}): WebPageDestination {
  const separator = input.os === "windows" ? "\\" : "/";
  const rawSubfolder = (input.subfolder ?? "").trim();
  const cleaned = rawSubfolder.replace(/^[\\/]+|[\\/]+$/g, "");
  const segments = cleaned.split(/[\\/]+/).filter((segment) => segment.length > 0);
  const invalid = /[\u0000-\u001f\u007f]/.test(rawSubfolder)
    || segments.some((segment) => segment === "." || segment === "..");
  const normalizedSubfolder = input.os === "windows" ? cleaned.replace(/\//g, "\\") : cleaned;
  const base = input.basePath.replace(/[\\/]+$/, "");
  const directory = cleaned ? `${base}${separator}${normalizedSubfolder}` : base;
  const fileName = (input.fileName ?? "").trim() || "index.html";
  const path = `${directory.replace(/[\\/]+$/, "")}${separator}${fileName}`;
  return {
    directory,
    path,
    fileName,
    subfolderError: invalid ? "La subcarpeta no puede contener segmentos . ni .. ni caracteres no permitidos" : null,
  };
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

export type FileRootsParseResult = { ok: true; roots: string[] } | { ok: false; message: string };

/** Normaliza y valida la allowlist de raíces permitidas; compartido por backend y panel. */
export function parseFileRoots(value: unknown, os: OsType): FileRootsParseResult {
  if (value === undefined) return { ok: true, roots: [] };
  if (!Array.isArray(value) || value.length > 20) {
    return { ok: false, message: os === "linux"
      ? "La lista de raíces permitidas no es válida (máximo 20)."
      : "La lista de raíces permitidas no es válida (máximo 20)." };
  }
  const roots: string[] = [];
  for (const entry of value) {
    if (typeof entry !== "string" || entry.length < 2 || entry.length > 256 || /[\u0000-\u001f\u007f]/.test(entry)) {
      return { ok: false, message: "Cada ruta permitida debe tener entre 2 y 256 caracteres y no incluir caracteres de control." };
    }
    if (os === "linux") {
      if (!entry.startsWith("/") || entry.split("/").some((segment) => segment === "." || segment === "..")) {
        return { ok: false, message: "Usa rutas absolutas de Linux que empiecen por / y no contengan . ni .." };
      }
      const normalized = entry.replace(/\/+$/, "");
      if (!normalized) return { ok: false, message: "No se permite / como raíz permitida." };
      roots.push(normalized);
    } else {
      if (!/^[A-Za-z]:[\\/]/.test(entry) || entry.split(/[\\/]/).some((segment) => segment === "." || segment === "..")) {
        return { ok: false, message: "Usa rutas absolutas de Windows como C:\\Carpeta y no incluyas . ni .." };
      }
      const normalized = entry.replace(/\//g, "\\").replace(/\\+$/, "");
      if (!/^[A-Za-z]:\\.+$/.test(normalized)) return { ok: false, message: "No se permite la raíz de una unidad; indica una carpeta." };
      roots.push(normalized);
    }
  }
  return { ok: true, roots: [...new Set(roots)] };
}

export function safeReturnPath(value: unknown): string {
  if (typeof value !== "string" || !/^\/(?!\/)[^\\\s]*$/.test(value)) return "/";
  const path = new URL(value, "https://infraops.invalid");
  if (path.pathname.startsWith("//")) return "/";
  if (!/^\/(?:servidores(?:\/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})?|nube|aprobaciones|usuarios|auditoria|configuracion(?:\/(?:certificados|roles|permisos))?|acceso-mcp)?\/?$/i.test(path.pathname)) return "/";
  return path.pathname + path.search + path.hash;
}

/** Temas del canal de tiempo real (`/api/events`). El backend filtra cada evento también por permiso y alcance. */
export const realtimeTopics = [
  "operations",
  "actions",
  "file_changes",
  "servers",
  "cloud",
  "users",
  "settings",
  "tokens",
  "audit",
] as const;

export type RealtimeTopic = (typeof realtimeTopics)[number];

/** Envoltorio público de un evento de tiempo real; nunca incluye credenciales, tokens ni secretos. */
export interface RealtimeEvent<Payload = Record<string, unknown>> {
  id: number;
  topic: RealtimeTopic;
  type: string;
  occurredAt: string;
  serverId: string | null;
  resourceId: string | null;
  actorId: string | null;
  requestedBy: string | null;
  payload: Payload;
}

export type RealtimeConnectionStatus = "connecting" | "connected" | "reconnecting" | "offline";
