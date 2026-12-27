import { randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { posix as posixPath, win32 as win32Path } from "node:path";
import { z } from "zod";
import {
  adminCommandIds,
  allowedLogFiles,
  allowedWindowsEventLogs,
  type AdminCommandId,
  type CertificateInfo,
  type ConnectorRegistry,
  type DiskUsageEntry,
  type FileOperationResult,
  type FilePermissionInfo,
  type FirewallRuleInfo,
  type FirewallRuleSnapshot,
  type FolderUsage,
  type IisInventory,
  type ListeningPort,
  type LogLevel,
  type LogSearchQuery,
  type LogSearchResult,
  type LogSources,
  type LogTail,
  type LogTailQuery,
  type NetworkConnectionInfo,
  type NetworkInfo,
  type NetworkProbeResult,
  type PackageInfo,
  type PackageUpdate,
  type PortProcessInfo,
  type ProcessInfo,
  type ProcessQuery,
  type RebootStatus,
  type RemoteDirectoryListing,
  type RemoteFileSearchResult,
  type RemoteFileSummary,
  type RemoteTextFile,
  type ScheduledTaskDefinition,
  type ScheduledTaskInfo,
  type ScheduledTaskSnapshot,
  type ServerAdminConnector,
  type ServerDiagnosticsConnector,
  type ServerFilesConnector,
  type ServerInventoryConnector,
  type ServerOperationConnector,
  type ServerTerminalConnector,
  type SharedFolderInfo,
  type SystemAccounts,
  type SystemInfo,
  type TerminalHandle,
  type TimeSyncStatus,
  type WindowsDetails,
} from "../interfaces/server-connector.js";
import type { AuditFilter, InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import type { ActionRequest, FileChangeOperation, FileChangeRequest, ConnectionCheck, OperationRequest, OperationWindow, PublicServer, ServerCredentials, ServerRecord, ServerRegistrationInput, ServiceAction, User } from "../types/domain.js";
import { decryptSecret, encryptSecret } from "../crypto.js";
import { config } from "../config.js";
import { verifyAuditChain as verifyAuditChainEntries, type AuditVerification } from "../audit-integrity.js";
import { getOperationDefinition, isProtectedWindowsProcess, operationCatalog, operationSupportsRollback, windowsLocalGroupSids, type OperationId } from "../operations/catalog.js";
import { validateNetworkProbe } from "../network-probe.js";
import { can, canAccessServer, canApproveOwnAction } from "./authorization-service.js";

export class AccessError extends Error {}
export class ValidationError extends Error {}
export class MissingEntityError extends Error {}
export class ConnectorError extends Error {}

type OperationAuditDetails = Record<string, string | number | boolean | null>;
type OperationExecutionOutcome =
  | { status: "succeeded"; result: string; audit: OperationAuditDetails }
  | { status: "failed"; result: string; audit: OperationAuditDetails; retryable: boolean; errorSummary: string };

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, message: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return new Promise<T>((resolve, reject) => {
    timer = setTimeout(() => reject(new Error(message)), timeoutMs);
    promise.then(
      (value) => { if (timer) clearTimeout(timer); resolve(value); },
      (error) => { if (timer) clearTimeout(timer); reject(error); },
    );
  });
}

const MAX_FILE_BYTES = 1024 * 1024;
const allowedReadFileName = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export interface TailLogInput {
  lines?: number;
  unit?: string;
  path?: string;
  logName?: string;
  level?: LogLevel;
  since?: string;
}

export interface AuditExportInput {
  format?: "jsonl" | "csv";
  eventType?: string;
  actor?: string;
  targetType?: string;
  targetId?: string;
  from?: string;
  to?: string;
  limit?: number;
}

function auditFilterFromSearch(query: z.infer<typeof auditSearchSchema>): AuditFilter {
  return {
    ...(query.eventType ? { eventType: query.eventType } : {}),
    ...(query.actor ? { actor: query.actor } : {}),
    ...(query.targetType ? { targetType: query.targetType } : {}),
    ...(query.targetId ? { targetId: query.targetId } : {}),
    ...(query.from ? { from: query.from } : {}),
    ...(query.to ? { to: query.to } : {}),
  };
}

export interface SearchLogsInput extends TailLogInput {
  pattern: string;
  maxMatches?: number;
}

export interface FileChangeInput {
  path: string;
  shareName?: string;
  owner?: string;
  group?: string;
  mode?: string;
  principal?: string;
  access?: "read" | "modify" | "full";
  acl?: Array<{ principal: string; rights: "read" | "modify" | "full"; access: "allow" | "deny" }>;
  recursive?: boolean;
}

export interface AuditSearchInput {
  eventType?: string;
  actor?: string;
  targetType?: string;
  targetId?: string;
  from?: string;
  to?: string;
  limit?: number;
}

const diagnosticPortSchema = z.number().int("El puerto debe ser un número entero entre 1 y 65535").min(1, "El puerto debe ser un número entero entre 1 y 65535").max(65535, "El puerto debe ser un número entero entre 1 y 65535");
const diagnosticProcessSchema = z.object({
  limit: z.number().int("El límite de procesos debe ser un entero entre 1 y 100").min(1, "El límite de procesos debe ser un entero entre 1 y 100").max(100, "El límite de procesos debe ser un entero entre 1 y 100").optional(),
  sortBy: z.enum(["cpu", "memory"], "El criterio de orden de procesos debe ser cpu o memory").optional(),
  filter: z.string().trim().max(100, "El filtro de procesos no es válido").refine((value) => !/[\u0000-\u001f\u007f]/.test(value), "El filtro de procesos no es válido").optional(),
}).strict();
const logLevelSchema = z.enum(["debug", "info", "warning", "error", "critical"], "El nivel de log no es válido");
const isoDateSchema = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/, "La fecha debe estar en formato ISO 8601 con zona horaria").refine((value) => !Number.isNaN(Date.parse(value)), "La fecha no es válida");
const diagnosticLogSchema = z.object({
  lines: z.number().int("El número de líneas debe ser un entero entre 1 y 200").min(1, "El número de líneas debe ser un entero entre 1 y 200").max(200, "El número de líneas debe ser un entero entre 1 y 200").optional(),
  unit: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,127}$/, "La unidad de servicio no es válida").optional(),
  path: z.string().min(1, "El archivo de log no es válido").max(256, "El archivo de log no es válido").optional(),
  logName: z.string().min(1, "El registro de eventos no es válido").max(100, "El registro de eventos no es válido").optional(),
  level: logLevelSchema.optional(),
  since: isoDateSchema.optional(),
}).strict();
const searchLogsSchema = diagnosticLogSchema.extend({
  pattern: z.string().min(1, "El patrón de búsqueda es obligatorio").max(100, "El patrón de búsqueda es demasiado largo").refine((value) => !/[\u0000-\u001f\u007f]/.test(value), "El patrón de búsqueda no es válido"),
  maxMatches: z.number().int("El número de coincidencias debe estar entre 1 y 100").min(1, "El número de coincidencias debe estar entre 1 y 100").max(100, "El número de coincidencias debe estar entre 1 y 100").optional(),
});

const pathInputSchema = z.string().min(1, "La ruta es obligatoria").max(4096, "La ruta es demasiado larga");
const fileDirectorySchema = z.object({
  path: pathInputSchema,
  limit: z.number().int("El límite debe estar entre 1 y 200").min(1, "El límite debe estar entre 1 y 200").max(200, "El límite debe estar entre 1 y 200").optional(),
}).strict();
const fileSearchSchema = z.object({
  path: pathInputSchema,
  pattern: z.string().min(1, "El patrón es obligatorio").max(100, "El patrón es demasiado largo").refine((value) => !/[\u0000-\u001f\u007f]/.test(value), "El patrón no es válido"),
  limit: z.number().int("El límite debe estar entre 1 y 200").min(1, "El límite debe estar entre 1 y 200").max(200, "El límite debe estar entre 1 y 200").optional(),
}).strict();
const aclEntrySchema = z.object({
  principal: z.string().regex(/^[A-Za-z0-9 ._\\@-]{1,128}$/, "El principal de la ACL no es válido"),
  rights: z.enum(["read", "modify", "full"], "Los derechos de la ACL no son válidos"),
  access: z.enum(["allow", "deny"], "El tipo de acceso de la ACL no es válido"),
}).strict();
const fileChangeSchema = z.object({
  path: pathInputSchema,
  shareName: z.string().regex(/^[A-Za-z0-9._-]{1,80}$/, "El nombre del recurso compartido no es válido").optional(),
  owner: z.string().regex(/^[A-Za-z0-9 ._\\@-]{1,128}$/, "El propietario no es válido").optional(),
  group: z.string().regex(/^[A-Za-z0-9_.-]{1,64}$/, "El grupo no es válido").optional(),
  mode: z.string().regex(/^[0-7]{3,4}$/, "El modo debe ser octal de 3 o 4 dígitos").optional(),
  principal: z.string().regex(/^[A-Za-z0-9 ._\\@-]{1,128}$/, "El principal no es válido").optional(),
  access: z.enum(["read", "modify", "full"], "El acceso no es válido").optional(),
  acl: z.array(aclEntrySchema).max(20, "La lista de ACL es demasiado larga").optional(),
  recursive: z.boolean().optional(),
}).strict();
const inventoryLimitSchema = z.number().int("El límite debe estar entre 1 y 200").min(1, "El límite debe estar entre 1 y 200").max(200, "El límite debe estar entre 1 y 200").optional();
const packageQuerySchema = z.object({
  filter: z.string().trim().max(100, "El filtro de paquetes no es válido").refine((value) => !/[\u0000-\u001f\u007f]/.test(value), "El filtro de paquetes no es válido").optional(),
  limit: inventoryLimitSchema,
}).strict();
const auditSearchSchema = z.object({
  eventType: z.string().trim().min(1, "El tipo de evento no es válido").max(120, "El tipo de evento no es válido").regex(/^[A-Za-z0-9._:-]+$/, "El tipo de evento no es válido").optional(),
  actor: z.string().trim().min(1, "El actor no es válido").max(200, "El actor no es válido").optional(),
  targetType: z.string().trim().min(1, "El tipo de objetivo no es válido").max(100, "El tipo de objetivo no es válido").optional(),
  targetId: z.string().trim().min(1, "El identificador de objetivo no es válido").max(200, "El identificador de objetivo no es válido").optional(),
  from: isoDateSchema.optional(),
  to: isoDateSchema.optional(),
  limit: z.number().int("El límite debe estar entre 1 y 200").min(1, "El límite debe estar entre 1 y 200").max(200, "El límite debe estar entre 1 y 200").optional(),
}).strict();

const DEFAULT_FILE_ROOTS: Record<"linux" | "windows", string[]> = {
  linux: ["/var/www", "/srv", "/opt", "/etc/nginx"],
  windows: ["C:\\inetpub", "C:\\Shares"],
};
const sensitiveFileName = /^(?:\.env(?:\..+)?|id_(?:rsa|dsa|ecdsa|ed25519)|\.pgpass|\.netrc|.+\.(?:pem|key|p12|pfx|kdbx|jks|keystore))$/i;

function fileChangePermission(operation: FileChangeOperation): string {
  return operation === "create_folder" ? "servers:files:write" : "servers:shares:manage";
}

export interface FileRootServerSettings {
  id: string;
  name: string;
  host: string;
  os: "linux" | "windows";
  connector: "ssh" | "winrm";
  fileRoots: string[];
  effectiveFileRoots: string[];
  defaultFileRoots: string[];
  usesDefaults: boolean;
}

function effectiveFileRoots(server: { os: "linux" | "windows"; fileRoots?: string[] }): string[] {
  return server.fileRoots?.length ? server.fileRoots : DEFAULT_FILE_ROOTS[server.os];
}

function fileRootServerSettings(server: Pick<PublicServer, "id" | "name" | "host" | "os" | "connector" | "fileRoots">): FileRootServerSettings {
  const configured = server.fileRoots ?? [];
  return {
    id: server.id,
    name: server.name,
    host: server.host,
    os: server.os,
    connector: server.connector,
    fileRoots: configured,
    effectiveFileRoots: effectiveFileRoots(server),
    defaultFileRoots: DEFAULT_FILE_ROOTS[server.os],
    usesDefaults: configured.length === 0,
  };
}

function normalizeRemotePath(os: "linux" | "windows", rawPath: string): string {
  if (typeof rawPath !== "string" || rawPath.length < 1 || rawPath.length > 4096 || /[\u0000-\u001f\u007f]/.test(rawPath)) {
    throw new ValidationError("La ruta no es válida");
  }
  if (os === "linux") {
    if (!rawPath.startsWith("/")) throw new ValidationError("La ruta debe ser absoluta");
    if (rawPath.split("/").some((segment) => segment === "." || segment === "..")) throw new ValidationError("La ruta no puede contener . ni ..");
    const normalized = posixPath.normalize(rawPath).replace(/\/+$/, "");
    if (!normalized) throw new ValidationError("No se permite operar sobre la raíz del sistema");
    return normalized;
  }
  if (!/^[A-Za-z]:[\\/]/.test(rawPath)) throw new ValidationError("La ruta debe ser una ruta absoluta de Windows");
  if (rawPath.split(/[\\/]/).some((segment) => segment === "." || segment === "..")) throw new ValidationError("La ruta no puede contener . ni ..");
  const normalized = win32Path.normalize(rawPath).replace(/\\+$/, "");
  if (!/^[A-Za-z]:\\[^\\]+/.test(normalized)) throw new ValidationError("No se permite operar sobre la raíz de una unidad");
  return normalized;
}

function resolveAllowedRemotePath(server: ServerRecord, rawPath: string, allowRoot: boolean): { root: string; path: string } {
  const path = normalizeRemotePath(server.os, rawPath);
  for (const configuredRoot of effectiveFileRoots(server)) {
    const root = normalizeRemotePath(server.os, configuredRoot);
    const pathComparable = server.os === "windows" ? path.toLowerCase() : path;
    const rootComparable = server.os === "windows" ? root.toLowerCase() : root;
    const separator = server.os === "windows" ? "\\" : "/";
    const within = pathComparable === rootComparable || pathComparable.startsWith(`${rootComparable}${separator}`);
    if (!within) continue;
    if (!allowRoot && pathComparable === rootComparable) throw new ValidationError("La ruta no puede ser la raíz permitida");
    return { root, path };
  }
  throw new ValidationError("La ruta no está dentro de las raíces permitidas del servidor");
}

function resolveLogSource(server: ServerRecord, query: { unit?: string; path?: string; logName?: string }): { kind: "unit" | "file" | "eventlog"; value: string } {
  const supplied = [query.unit, query.path, query.logName].filter((value) => value !== undefined).length;
  if (supplied !== 1) throw new ValidationError("Indica exactamente un origen de log: unit, path o logName");
  if (server.os === "linux") {
    if (query.unit !== undefined) return { kind: "unit", value: query.unit };
    if (query.path !== undefined) {
      if (!(allowedLogFiles as readonly string[]).includes(query.path)) throw new ValidationError("El archivo de log no está en la lista permitida");
      return { kind: "file", value: query.path };
    }
    throw new ValidationError("En Linux usa unit o path para leer un log");
  }
  if (query.logName === undefined) throw new ValidationError("En Windows usa logName para leer un registro de eventos");
  const canonical = allowedWindowsEventLogs.find((name) => name.toLowerCase() === query.logName?.toLowerCase());
  if (!canonical) throw new ValidationError("El registro de eventos no está en la lista permitida");
  return { kind: "eventlog", value: canonical };
}

function parseDiagnostic<T>(schema: z.ZodType<T>, value: unknown, fallback: string): T {
  const result = schema.safeParse(value);
  if (!result.success) throw new ValidationError(result.error.issues[0]?.message || fallback);
  return result.data;
}

function validateFileChangeInput(server: ServerRecord, operation: FileChangeOperation, input: unknown): Record<string, unknown> {
  const parsed = parseDiagnostic(fileChangeSchema, input ?? {}, "Los parámetros de la operación no son válidos");
  const resolved = resolveAllowedRemotePath(server, parsed.path, false);
  if (operation === "create_folder") {
    if (parsed.shareName !== undefined || parsed.owner !== undefined || parsed.group !== undefined || parsed.mode !== undefined
      || parsed.principal !== undefined || parsed.access !== undefined || parsed.acl !== undefined || parsed.recursive !== undefined) {
      throw new ValidationError("create_folder solo acepta path");
    }
    return { root: resolved.root, path: resolved.path };
  }
  if (operation === "create_shared_folder") {
    if (server.os === "linux") {
      if (parsed.shareName !== undefined || parsed.principal !== undefined || parsed.access !== undefined || parsed.acl !== undefined || parsed.recursive !== undefined) {
        throw new ValidationError("shareName, principal, access, acl y recursive solo aplican a Windows");
      }
      return {
        root: resolved.root,
        path: resolved.path,
        ...(parsed.owner !== undefined ? { owner: parsed.owner } : {}),
        ...(parsed.group !== undefined ? { group: parsed.group } : {}),
        ...(parsed.mode !== undefined ? { mode: parsed.mode } : {}),
      };
    }
    if (parsed.mode !== undefined || parsed.owner !== undefined || parsed.group !== undefined || parsed.acl !== undefined || parsed.recursive !== undefined) {
      throw new ValidationError("mode, owner, group, acl y recursive solo aplican a Linux");
    }
    if (!parsed.shareName || !parsed.principal) throw new ValidationError("En Windows indica shareName y principal para crear la carpeta compartida");
    return {
      root: resolved.root,
      path: resolved.path,
      shareName: parsed.shareName,
      principal: parsed.principal,
      access: parsed.access ?? "read",
    };
  }
  if (server.os === "linux") {
    if (parsed.acl?.length) throw new ValidationError("Las ACL solo están disponibles en Windows; usa mode, owner o group");
    if (!parsed.mode && !parsed.owner && !parsed.group) throw new ValidationError("Indica al menos mode, owner o group");
    return {
      root: resolved.root,
      path: resolved.path,
      ...(parsed.mode !== undefined ? { mode: parsed.mode } : {}),
      ...(parsed.owner !== undefined ? { owner: parsed.owner } : {}),
      ...(parsed.group !== undefined ? { group: parsed.group } : {}),
      recursive: parsed.recursive === true,
    };
  }
  if (parsed.mode !== undefined || parsed.group !== undefined) throw new ValidationError("mode y group solo aplican a Linux");
  if (!parsed.owner && !parsed.acl?.length) throw new ValidationError("En Windows indica owner o al menos una entrada acl");
  return {
    root: resolved.root,
    path: resolved.path,
    ...(parsed.owner !== undefined ? { owner: parsed.owner } : {}),
    ...(parsed.acl?.length ? { acl: parsed.acl } : {}),
    recursive: parsed.recursive === true,
  };
}

function assertReadFileName(fileName: string): void {
  if (!allowedReadFileName.test(fileName) || fileName === "." || fileName === "..") {
    throw new ValidationError("El nombre del archivo no está permitido");
  }
}

function encodeUtf8(content: string): Buffer {
  const buffer = Buffer.from(content, "utf8");
  if (buffer.byteLength > MAX_FILE_BYTES) throw new ValidationError("El archivo supera el límite de 1 MiB");
  if (buffer.toString("utf8") !== content) throw new ValidationError("El contenido debe ser UTF-8 válido");
  return buffer;
}

function safeCorrelationId(value?: string): string {
  return value && /^[A-Za-z0-9._:-]{1,64}$/.test(value) ? value : randomUUID();
}

function normalizeFileRoots(value: unknown, os: "linux" | "windows"): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > 20) throw new ValidationError("La lista de raíces permitidas no es válida");
  const roots: string[] = [];
  for (const entry of value) {
    if (typeof entry !== "string" || entry.length < 2 || entry.length > 256 || /[\u0000-\u001f\u007f]/.test(entry)) {
      throw new ValidationError("La ruta de la raíz permitida no es válida");
    }
    if (os === "linux") {
      if (!entry.startsWith("/") || entry.split("/").some((segment) => segment === "." || segment === "..")) {
        throw new ValidationError("La raíz permitida debe ser una ruta absoluta sin . ni ..");
      }
      const normalized = entry.replace(/\/+$/, "");
      if (!normalized) throw new ValidationError("No se permite / como raíz permitida");
      roots.push(normalized);
    } else {
      if (!/^[A-Za-z]:[\\/]/.test(entry) || entry.split(/[\\/]/).some((segment) => segment === "." || segment === "..")) {
        throw new ValidationError("La raíz permitida debe ser una ruta absoluta de Windows sin . ni ..");
      }
      const normalized = entry.replace(/\//g, "\\").replace(/\\+$/, "");
      if (!/^[A-Za-z]:\\.+$/.test(normalized)) throw new ValidationError("No se permite la raíz de una unidad como carpeta permitida");
      roots.push(normalized);
    }
  }
  return [...new Set(roots)];
}

function normalizeServerInput(input: ServerRegistrationInput): ServerRegistrationInput {
  if (input.location !== undefined && !["on_premise", "aws", "azure"].includes(input.location)) throw new ValidationError("Ubicación de servidor inválida");
  const host = input.host.trim().toLowerCase();
  if (!input.name.trim() || input.name.length > 100) throw new ValidationError("El nombre debe tener entre 1 y 100 caracteres");
  if (!host || host === "localhost" || host.endsWith(".localhost") || ["127.0.0.1", "::1", "0.0.0.0"].includes(host)) {
    throw new ValidationError("Registra la IP o nombre de un servidor remoto, no localhost");
  }
  if (isIP(host) === 0 && !/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(host)) {
    throw new ValidationError("La IP o nombre del servidor no es válido");
  }
  if ((input.os === "linux" && input.connector !== "ssh") || (input.os === "windows" && input.connector !== "winrm")) {
    throw new ValidationError("El conector no corresponde con el sistema operativo seleccionado");
  }
  if (!input.credentials.username || (!input.credentials.password && !input.credentials.privateKey)) {
    throw new ValidationError("Se requiere usuario y contraseña o llave privada");
  }
  if (input.connector === "ssh" && !input.credentials.hostFingerprint) {
    throw new ValidationError("La huella SHA-256 de la llave SSH del servidor es obligatoria");
  }
  if (input.connector === "winrm" && input.port !== 5986) {
    throw new ValidationError("WinRM debe usar el puerto 5986 con TLS");
  }
  if (input.connector === "winrm" && !input.credentials.password) {
    throw new ValidationError("WinRM requiere una contraseña");
  }
  if (!Number.isInteger(input.port) || input.port < 1 || input.port > 65535) {
    throw new ValidationError("El puerto está fuera del rango permitido");
  }
  return {
    ...input,
    name: input.name.trim(),
    host,
    tags: (input.tags ?? []).slice(0, 20),
    ...(input.fileRoots !== undefined ? { fileRoots: normalizeFileRoots(input.fileRoots, input.os) } : {}),
  };
}

export class InfrastructureService {
  private lastStaleRecoveryAt = 0;

  constructor(
    private readonly repository: InfrastructureRepository,
    private readonly connectors: ConnectorRegistry,
  ) {}

  private require(user: User, permission: string): void {
    if (!can(user, permission)) throw new AccessError("No tienes permiso para esta operación");
  }

  private async authorizedServer(user: User, id: string, permission: string) {
    this.require(user, permission);
    if (!z.uuid().safeParse(id).success) throw new ValidationError("Identificador de servidor no válido");
    if (!canAccessServer(user, id)) throw new AccessError("No tienes acceso a este servidor");
    const server = await this.repository.getServer(id);
    if (!server) throw new MissingEntityError("Servidor no encontrado");
    return server;
  }

  private credentials(ciphertext: string): ServerCredentials {
    return JSON.parse(decryptSecret(ciphertext)) as ServerCredentials;
  }

  private async adminConnector(user: User, serverId: string, permission: string, elevated = false) {
    if (elevated && user.role !== "root" && user.role !== "admin") {
      throw new AccessError("La ejecución administrativa requiere rol Root o Admin");
    }
    const server = await this.authorizedServer(user, serverId, permission);
    if (server.connector !== "ssh") throw new ConnectorError("La operación administrativa requiere un servidor SSH");
    const connector = this.connectors.ssh as typeof this.connectors.ssh & Partial<ServerAdminConnector>;
    return { server, connector, credentials: this.credentials(server.credentialCiphertext) };
  }

  private async runAdminOperation<T>(
    user: User,
    serverId: string,
    operation: string,
    permission: string,
    elevated: boolean,
    details: Record<string, string | number | boolean | null>,
    action: (connector: Partial<ServerAdminConnector>, server: ServerRecord, credentials: ServerCredentials) => Promise<T>,
    requestedCorrelationId?: string,
  ): Promise<T> {
    const startedAt = Date.now();
    const correlationId = safeCorrelationId(requestedCorrelationId);
    try {
      const { server, connector, credentials } = await this.adminConnector(user, serverId, permission, elevated);
      const result = await action(connector, server, credentials);
      await this.repository.addAudit(user.id, "server.admin.operation", "server", server.id, {
        operation, outcome: "succeeded", role: user.role, durationMs: Date.now() - startedAt, correlationId, ...details,
      });
      return result;
    } catch (error) {
      const denied = error instanceof AccessError || error instanceof ValidationError || error instanceof MissingEntityError;
      await this.repository.addAudit(user.id, denied ? "server.admin.denied" : "server.admin.failed", "server", serverId.slice(0, 128), {
        operation, outcome: denied ? "denied" : "failed", durationMs: Date.now() - startedAt,
        role: user.role, correlationId, ...details,
      });
      if (error instanceof AccessError || error instanceof ValidationError || error instanceof MissingEntityError || error instanceof ConnectorError) throw error;
      throw new ConnectorError("No se pudo completar la operación administrativa");
    }
  }

  private async diagnosticConnector(user: User, serverId: string) {
    const server = await this.authorizedServer(user, serverId, "servers:diagnostics:read");
    const connector = this.connectors[server.connector] as ConnectorRegistry["ssh"] & Partial<ServerDiagnosticsConnector>;
    if (typeof connector.systemInfo !== "function") throw new ConnectorError("El conector no admite operaciones de diagnóstico");
    return { server, connector: connector as ServerDiagnosticsConnector, credentials: this.credentials(server.credentialCiphertext) };
  }

  private async runDiagnosticOperation<T>(
    user: User,
    serverId: string,
    operation: string,
    details: Record<string, string | number | boolean | null>,
    action: (connector: ServerDiagnosticsConnector, server: ServerRecord, credentials: ServerCredentials) => Promise<T>,
  ): Promise<T> {
    const startedAt = Date.now();
    let server: ServerRecord | undefined;
    try {
      const diagnostic = await this.diagnosticConnector(user, serverId);
      server = diagnostic.server;
      const result = await action(diagnostic.connector, diagnostic.server, diagnostic.credentials);
      await this.repository.addAudit(user.id, "server.diagnostic.operation", "server", diagnostic.server.id, {
        operation, outcome: "succeeded", connector: diagnostic.server.connector, durationMs: Date.now() - startedAt, ...details,
      });
      return result;
    } catch (error) {
      const denied = error instanceof AccessError || error instanceof ValidationError || error instanceof MissingEntityError;
      if (!denied && !(error instanceof ConnectorError)) {
        const detail = error instanceof Error ? error.message : String(error);
        console.error(`Fallo en diagnóstico (${operation})${server ? ` (${server.connector}) con ${server.host}` : ""}: ${detail.slice(0, 500)}`);
      }
      await this.repository.addAudit(user.id, denied ? "server.diagnostic.denied" : "server.diagnostic.failed", "server", serverId.slice(0, 128), {
        operation, outcome: denied ? "denied" : "failed", durationMs: Date.now() - startedAt, ...details,
      });
      if (denied || error instanceof ConnectorError) throw error;
      throw new ConnectorError("No se pudo completar la operación de diagnóstico");
    }
  }

  private async filesConnector(user: User, serverId: string, permission: string) {
    const server = await this.authorizedServer(user, serverId, permission);
    const connector = this.connectors[server.connector] as ConnectorRegistry["ssh"] & Partial<ServerFilesConnector>;
    if (typeof connector.listDirectory !== "function") throw new ConnectorError("El conector no admite operaciones de archivos");
    return { server, connector: connector as ServerFilesConnector, credentials: this.credentials(server.credentialCiphertext) };
  }

  private async runFilesOperation<T>(
    user: User,
    serverId: string,
    permission: string,
    operation: string,
    details: Record<string, string | number | boolean | null>,
    action: (connector: ServerFilesConnector, server: ServerRecord, credentials: ServerCredentials) => Promise<T>,
  ): Promise<T> {
    const startedAt = Date.now();
    let server: ServerRecord | undefined;
    try {
      const files = await this.filesConnector(user, serverId, permission);
      server = files.server;
      const result = await action(files.connector, files.server, files.credentials);
      await this.repository.addAudit(user.id, "server.files.operation", "server", files.server.id, {
        operation, outcome: "succeeded", connector: files.server.connector, durationMs: Date.now() - startedAt, ...details,
      });
      return result;
    } catch (error) {
      const denied = error instanceof AccessError || error instanceof ValidationError || error instanceof MissingEntityError;
      if (!denied && !(error instanceof ConnectorError)) {
        const detail = error instanceof Error ? error.message : String(error);
        console.error(`Fallo en archivos (${operation})${server ? ` (${server.connector}) con ${server.host}` : ""}: ${detail.slice(0, 500)}`);
      }
      await this.repository.addAudit(user.id, denied ? "server.files.denied" : "server.files.failed", "server", serverId.slice(0, 128), {
        operation, outcome: denied ? "denied" : "failed", durationMs: Date.now() - startedAt, ...details,
      });
      if (denied || error instanceof ConnectorError) throw error;
      throw new ConnectorError("No se pudo completar la operación de archivos");
    }
  }

  private async inventoryConnector(user: User, serverId: string) {
    const server = await this.authorizedServer(user, serverId, "servers:inventory:read");
    const connector = this.connectors[server.connector] as ConnectorRegistry["ssh"] & Partial<ServerInventoryConnector>;
    if (typeof connector.listCertificates !== "function") throw new ConnectorError("El conector no admite operaciones de inventario");
    return { server, connector: connector as ServerInventoryConnector, credentials: this.credentials(server.credentialCiphertext) };
  }

  private async runInventoryOperation<T>(
    user: User,
    serverId: string,
    operation: string,
    details: Record<string, string | number | boolean | null>,
    action: (connector: ServerInventoryConnector, server: ServerRecord, credentials: ServerCredentials) => Promise<T>,
  ): Promise<T> {
    const startedAt = Date.now();
    let server: ServerRecord | undefined;
    try {
      const inventory = await this.inventoryConnector(user, serverId);
      server = inventory.server;
      const result = await action(inventory.connector, inventory.server, inventory.credentials);
      await this.repository.addAudit(user.id, "server.inventory.operation", "server", inventory.server.id, {
        operation, outcome: "succeeded", connector: inventory.server.connector, durationMs: Date.now() - startedAt, ...details,
      });
      return result;
    } catch (error) {
      const denied = error instanceof AccessError || error instanceof ValidationError || error instanceof MissingEntityError;
      if (!denied && !(error instanceof ConnectorError)) {
        const detail = error instanceof Error ? error.message : String(error);
        console.error(`Fallo en inventario (${operation})${server ? ` (${server.connector}) con ${server.host}` : ""}: ${detail.slice(0, 500)}`);
      }
      await this.repository.addAudit(user.id, denied ? "server.inventory.denied" : "server.inventory.failed", "server", serverId.slice(0, 128), {
        operation, outcome: denied ? "denied" : "failed", durationMs: Date.now() - startedAt, ...details,
      });
      if (denied || error instanceof ConnectorError) throw error;
      throw new ConnectorError("No se pudo completar la operación de inventario");
    }
  }

  private async requestFileChange(user: User, serverId: string, operation: FileChangeOperation, input: FileChangeInput): Promise<FileChangeRequest> {
    const permission = fileChangePermission(operation);
    try {
      const server = await this.authorizedServer(user, serverId, permission);
      const params = validateFileChangeInput(server, operation, input);
      const request = await this.repository.createFileChange({ serverId, operation, params, requestedBy: user });
      await this.repository.addAudit(user.id, "file.change.requested", "file-change", request.id, {
        operation, serverId, path: String(params.path ?? "").slice(0, 500),
      });
      return request;
    } catch (error) {
      const denied = error instanceof AccessError || error instanceof ValidationError || error instanceof MissingEntityError;
      if (denied) {
        await this.repository.addAudit(user.id, "file.change.denied", "server", serverId.slice(0, 128), { operation, outcome: "denied" });
      }
      throw error;
    }
  }

  private async executeFileChange(user: User, request: FileChangeRequest, permission: string): Promise<FileOperationResult> {
    const operation = request.operation;
    const startedAt = Date.now();
    let server: ServerRecord | undefined;
    let pathForAudit = "";
    try {
      server = await this.authorizedServer(user, request.serverId, permission);
      const stored = JSON.parse(request.paramsJson) as Record<string, unknown>;
      delete stored.root;
      const params = validateFileChangeInput(server, operation, stored);
      pathForAudit = String(params.path ?? "").slice(0, 500);
      const files = await this.filesConnector(user, request.serverId, permission);
      let result: FileOperationResult;
      if (operation === "create_folder") {
        result = await files.connector.createFolder(server, files.credentials, { root: String(params.root), path: String(params.path) });
      } else if (operation === "create_shared_folder") {
        result = await files.connector.createSharedFolder(server, files.credentials, {
          root: String(params.root),
          path: String(params.path),
          ...(typeof params.shareName === "string" ? { shareName: params.shareName } : {}),
          ...(typeof params.owner === "string" ? { owner: params.owner } : {}),
          ...(typeof params.group === "string" ? { group: params.group } : {}),
          ...(typeof params.mode === "string" ? { mode: params.mode } : {}),
          ...(typeof params.principal === "string" ? { principal: params.principal } : {}),
          ...(params.access === "read" || params.access === "modify" || params.access === "full" ? { access: params.access } : {}),
        });
      } else {
        result = await files.connector.setPermissions(server, files.credentials, {
          root: String(params.root),
          path: String(params.path),
          ...(typeof params.mode === "string" ? { mode: params.mode } : {}),
          ...(typeof params.owner === "string" ? { owner: params.owner } : {}),
          ...(typeof params.group === "string" ? { group: params.group } : {}),
          ...(Array.isArray(params.acl) ? { acl: params.acl as Array<{ principal: string; rights: "read" | "modify" | "full"; access: "allow" | "deny" }> } : {}),
          recursive: params.recursive === true,
        });
      }
      await this.repository.finishFileChange(request.id, "succeeded", result.summary);
      await this.repository.addAudit(user.id, "file.change.succeeded", "file-change", request.id, {
        operation, serverId: request.serverId, path: pathForAudit, durationMs: Date.now() - startedAt,
      });
      return result;
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      console.error(`Fallo en cambio de archivos (${operation})${server ? ` (${server.connector}) con ${server.host}` : ""}: ${detail.slice(0, 500)}`);
      await this.repository.finishFileChange(request.id, "failed", "No se pudo completar la operación");
      await this.repository.addAudit(user.id, "file.change.failed", "file-change", request.id, {
        operation, serverId: request.serverId, path: pathForAudit, durationMs: Date.now() - startedAt, outcome: "failed",
      });
      if (error instanceof AccessError || error instanceof ValidationError || error instanceof MissingEntityError || error instanceof ConnectorError) throw error;
      throw new ConnectorError("No se pudo completar la operación de archivos");
    }
  }

  private actionFilter(user: User) {
    return {
      allowedServerIds: user.allowedServerIds,
      ...(can(user, "actions:approve") ? {} : { requestedBy: user.id }),
    };
  }

  private actionActor(user: User) {
    return { id: user.id, allowedServerIds: user.allowedServerIds };
  }

  async listServers(user: User) {
    this.require(user, "servers:read");
    return this.repository.listServers({ allowedServerIds: user.allowedServerIds });
  }

  async listActions(user: User) {
    return this.repository.listActions(this.actionFilter(user));
  }

  async getAction(user: User, id: string) {
    return this.repository.getAction(id, this.actionFilter(user));
  }

  async listAudit(user: User, limit = 100) {
    this.require(user, "audit:read");
    return this.repository.listAudit(Math.min(Math.max(limit, 1), 200));
  }

  async registerServer(user: User, input: ServerRegistrationInput) {
    this.require(user, "servers:write");
    if (user.allowedServerIds !== null) throw new AccessError("El registro de nuevos servidores requiere alcance general");
    const server = normalizeServerInput(input);
    const credentialCiphertext = encryptSecret(JSON.stringify(server.credentials));
    const inserted = await this.repository.insertServer({
      name: server.name, host: server.host, os: server.os, connector: server.connector,
      port: server.port, credentialCiphertext, tags: server.tags ?? [], location: server.location ?? "on_premise",
      fileRoots: server.fileRoots ?? [],
    });
    await this.repository.addAudit(user.id, "server.created", "server", inserted.id, { name: inserted.name, host: inserted.host, os: inserted.os });
    return inserted;
  }

  async updateServer(user: User, id: string, input: ServerRegistrationInput) {
    const current = await this.authorizedServer(user, id, "servers:write");
    const server = normalizeServerInput(input);
    const credentialCiphertext = encryptSecret(JSON.stringify(server.credentials));
    const updated = await this.repository.updateServer(id, {
      name: server.name, host: server.host, os: server.os, connector: server.connector,
      port: server.port, credentialCiphertext, tags: server.tags ?? [], location: server.location ?? current.location,
      fileRoots: server.fileRoots ?? current.fileRoots ?? [],
    });
    if (!updated) throw new MissingEntityError("Servidor no encontrado");
    await this.repository.addAudit(user.id, "server.updated", "server", updated.id, { name: updated.name, host: updated.host });
    return updated;
  }

  async listFileRootSettings(user: User): Promise<FileRootServerSettings[]> {
    this.require(user, "servers:write");
    const servers = await this.repository.listServers({ allowedServerIds: user.allowedServerIds });
    return servers.map(fileRootServerSettings);
  }

  async updateServerFileRoots(user: User, id: string, fileRoots: unknown): Promise<FileRootServerSettings> {
    const current = await this.authorizedServer(user, id, "servers:write");
    const normalized = normalizeFileRoots(fileRoots, current.os);
    const updated = await this.repository.updateServer(id, {
      name: current.name,
      host: current.host,
      os: current.os,
      connector: current.connector,
      port: current.port,
      credentialCiphertext: current.credentialCiphertext,
      tags: current.tags ?? [],
      location: current.location ?? "on_premise",
      fileRoots: normalized,
    });
    if (!updated) throw new MissingEntityError("Servidor no encontrado");
    const view = fileRootServerSettings(updated);
    await this.repository.addAudit(user.id, "server.file_roots.updated", "server", updated.id, {
      fileRoots: JSON.stringify(normalized),
      rootCount: normalized.length,
      usesDefaults: view.usesDefaults,
    });
    return view;
  }

  async deleteServer(user: User, id: string): Promise<boolean> {
    try {
      await this.authorizedServer(user, id, "servers:write");
    } catch (error) {
      if (error instanceof MissingEntityError) return false;
      throw error;
    }
    const removed = await this.repository.deleteServer(id);
    if (removed) await this.repository.addAudit(user.id, "server.deleted", "server", id);
    return removed;
  }

  async checkServerConnection(user: User, id: string): Promise<ConnectionCheck> {
    this.require(user, "servers:read");
    const server = await this.authorizedServer(user, id, "servers:connect");
    let result: ConnectionCheck;
    try {
      await this.connectors[server.connector].checkConnection(server, this.credentials(server.credentialCiphertext));
      result = { connected: true, message: "Conexión confirmada" };
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      console.error(`Fallo al comprobar conexión (${server.connector}) con ${server.host}: ${detail.slice(0, 500)}`);
      result = { connected: false, message: "No se pudo confirmar la conexión. Revisa la configuración del servidor y las credenciales." };
    }
    await this.repository.addAudit(user.id, "server.connection.checked", "server", server.id, { connected: result.connected });
    return result;
  }

  async authorizeTerminalConnection(userId: string, serverId: string): Promise<{ allowed: true; user: User } | { allowed: false; status: 401 | 403 }> {
    const user = await this.repository.getUserById(userId);
    if (!user || (config.env === "production" && !config.installed && user.provider !== "oidc")) return { allowed: false, status: 401 };
    if ((user.role !== "root" && user.role !== "admin") || !can(user, "servers:terminal") || !can(user, "servers:read") || !can(user, "servers:connect") || !canAccessServer(user, serverId)) {
      await this.repository.addAudit(user.id, "server.terminal.denied", "server", serverId, { reason: "permission" });
      return { allowed: false, status: 403 };
    }
    return { allowed: true, user };
  }

  async openTerminal(user: User, serverId: string, onData: (data: string) => void, onClose: () => void): Promise<TerminalHandle> {
    const startedAt = Date.now();
    const sessionId = randomUUID();
    let authorized = false;
    let openedTerminal: TerminalHandle | undefined;
    try {
      this.require(user, "servers:read");
      this.require(user, "servers:connect");
      const { server, connector, credentials } = await this.adminConnector(user, serverId, "servers:terminal", true);
      authorized = true;
      const terminalConnector = connector as ServerAdminConnector & Partial<ServerTerminalConnector>;
      if (!terminalConnector.openTerminal) throw new ConnectorError("La terminal SSH no está disponible");
      let ended = false;
      const endSession = () => {
        if (ended) return;
        ended = true;
        this.repository.addAudit(user.id, "server.terminal.closed", "server", server.id, {
          sessionId, durationMs: Date.now() - startedAt,
        }).catch(() => undefined);
        onClose();
      };
      const terminal = await terminalConnector.openTerminal(server, credentials, onData, endSession);
      openedTerminal = terminal;
      await this.repository.addAudit(user.id, "server.terminal.opened", "server", server.id, { sessionId });
      return {
        write: (data) => terminal.write(data),
        resize: (cols, rows) => terminal.resize(cols, rows),
        close: () => { terminal.close(); endSession(); },
      };
    } catch (error) {
      openedTerminal?.close();
      await this.repository.addAudit(user.id, authorized ? "server.terminal.failed" : "server.terminal.denied", "server", serverId.slice(0, 128), {
        sessionId, durationMs: Date.now() - startedAt,
      });
      if (error instanceof AccessError || error instanceof ValidationError || error instanceof MissingEntityError || error instanceof ConnectorError) throw error;
      throw new ConnectorError("No se pudo abrir la terminal SSH");
    }
  }

  async serverHealth(user: User, serverId: string) {
    const server = await this.authorizedServer(user, serverId, "servers:health");
    try {
      return await this.connectors[server.connector].health(server, this.credentials(server.credentialCiphertext));
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      console.error(`Fallo al consultar salud (${server.connector}) con ${server.host}: ${detail.slice(0, 500)}`);
      throw new ConnectorError("No se pudo consultar la salud del servidor");
    }
  }

  async listServices(user: User, serverId: string) {
    const server = await this.authorizedServer(user, serverId, "services:read");
    try {
      return await this.connectors[server.connector].listServices(server, this.credentials(server.credentialCiphertext));
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      console.error(`Fallo al consultar servicios (${server.connector}) con ${server.host}: ${detail.slice(0, 500)}`);
      throw new ConnectorError("No se pudieron consultar los servicios");
    }
  }

  async systemInfo(user: User, serverId: string): Promise<SystemInfo> {
    return this.runDiagnosticOperation(user, serverId, "system.info", {}, (connector, server, credentials) => connector.systemInfo(server, credentials));
  }

  async listeningPorts(user: User, serverId: string): Promise<ListeningPort[]> {
    return this.runDiagnosticOperation(user, serverId, "ports.listening", {}, (connector, server, credentials) => connector.listeningPorts(server, credentials));
  }

  async findPort(user: User, serverId: string, port: number): Promise<PortProcessInfo | null> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.runDiagnosticOperation(user, serverId, "port.process", details, async (connector, server, credentials) => {
      const validPort = parseDiagnostic(diagnosticPortSchema, port, "El puerto no es válido");
      details.port = validPort;
      return connector.processByPort(server, credentials, validPort);
    });
  }

  async listProcesses(user: User, serverId: string, options: ProcessQuery = {}): Promise<ProcessInfo[]> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.runDiagnosticOperation(user, serverId, "processes.list", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(diagnosticProcessSchema, options ?? {}, "Los parámetros de procesos no son válidos");
      details.sortBy = query.sortBy ?? "cpu";
      details.limit = query.limit ?? 25;
      details.filterApplied = Boolean(query.filter);
      return connector.listProcesses(server, credentials, query);
    });
  }

  async diskUsage(user: User, serverId: string): Promise<DiskUsageEntry[]> {
    return this.runDiagnosticOperation(user, serverId, "disk.usage", {}, (connector, server, credentials) => connector.diskUsage(server, credentials));
  }

  async tailLog(user: User, serverId: string, input: TailLogInput = {}): Promise<LogTail> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.runDiagnosticOperation(user, serverId, "logs.tail", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(diagnosticLogSchema, input ?? {}, "Los parámetros del registro no son válidos");
      const source = resolveLogSource(server, query);
      const lines = query.lines ?? 50;
      if (source.kind === "file" && (query.level !== undefined || query.since !== undefined)) {
        throw new ValidationError("Los filtros level y since solo están disponibles para unit o logName");
      }
      const logQuery: LogTailQuery = {
        ...source,
        lines,
        ...(query.level !== undefined ? { level: query.level } : {}),
        ...(query.since !== undefined ? { since: query.since } : {}),
      };
      details.source = `${logQuery.kind}:${logQuery.value}`;
      details.lines = lines;
      details.filtered = Boolean(query.level || query.since);
      return connector.tailLog(server, credentials, logQuery);
    });
  }

  async searchLogs(user: User, serverId: string, input: SearchLogsInput): Promise<LogSearchResult> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.runDiagnosticOperation(user, serverId, "logs.search", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(searchLogsSchema, input ?? {}, "Los parámetros de búsqueda de logs no son válidos");
      const source = resolveLogSource(server, query);
      if (source.kind === "file" && (query.level !== undefined || query.since !== undefined)) {
        throw new ValidationError("Los filtros level y since solo están disponibles para unit o logName");
      }
      const searchQuery: LogSearchQuery = {
        ...source,
        pattern: query.pattern,
        lines: query.lines ?? 500,
        maxMatches: query.maxMatches ?? 20,
        ...(query.level !== undefined ? { level: query.level } : {}),
        ...(query.since !== undefined ? { since: query.since } : {}),
      };
      details.source = `${source.kind}:${source.value}`;
      details.lines = searchQuery.lines ?? 500;
      details.maxMatches = searchQuery.maxMatches ?? 20;
      details.patternLength = query.pattern.length;
      return connector.searchLogs(server, credentials, searchQuery);
    });
  }

  async logSources(user: User, serverId: string): Promise<LogSources> {
    return this.runDiagnosticOperation(user, serverId, "logs.sources", {}, (connector, server, credentials) => connector.logSources(server, credentials));
  }

  async listDirectory(user: User, serverId: string, input: { path: string; limit?: number }): Promise<RemoteDirectoryListing> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.runFilesOperation(user, serverId, "servers:files:read", "files.list", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(fileDirectorySchema, input ?? {}, "Los parámetros del listado no son válidos");
      const resolved = resolveAllowedRemotePath(server, query.path, true);
      details.path = resolved.path.slice(0, 500);
      details.limit = query.limit ?? 100;
      return connector.listDirectory(server, credentials, { ...resolved, limit: query.limit ?? 100 });
    });
  }

  async readTextFile(user: User, serverId: string, input: { path: string }): Promise<RemoteTextFile> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.runFilesOperation(user, serverId, "servers:files:read", "files.read", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(z.object({ path: pathInputSchema }).strict(), input ?? {}, "La ruta no es válida");
      const resolved = resolveAllowedRemotePath(server, query.path, false);
      const baseName = (server.os === "windows" ? resolved.path.split("\\") : resolved.path.split("/")).pop() ?? resolved.path;
      if (sensitiveFileName.test(baseName)) throw new ValidationError("El archivo está protegido por su nombre sensible");
      details.path = resolved.path.slice(0, 500);
      const file = await connector.readTextFile(server, credentials, { ...resolved, maxBytes: 64 * 1024 });
      details.bytes = file.size;
      details.truncated = file.truncated;
      return file;
    });
  }

  async searchFiles(user: User, serverId: string, input: { path: string; pattern: string; limit?: number }): Promise<RemoteFileSearchResult> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.runFilesOperation(user, serverId, "servers:files:read", "files.search", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(fileSearchSchema, input ?? {}, "Los parámetros de la búsqueda no son válidos");
      const resolved = resolveAllowedRemotePath(server, query.path, true);
      details.path = resolved.path.slice(0, 500);
      details.patternLength = query.pattern.length;
      details.limit = query.limit ?? 50;
      return connector.searchFiles(server, credentials, { ...resolved, pattern: query.pattern, maxResults: query.limit ?? 50 });
    });
  }

  async folderUsage(user: User, serverId: string, input: { path: string }): Promise<FolderUsage> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.runFilesOperation(user, serverId, "servers:files:read", "files.folder_usage", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(z.object({ path: pathInputSchema }).strict(), input ?? {}, "La ruta no es válida");
      const resolved = resolveAllowedRemotePath(server, query.path, true);
      details.path = resolved.path.slice(0, 500);
      return connector.folderUsage(server, credentials, resolved);
    });
  }

  async getPermissions(user: User, serverId: string, input: { path: string }): Promise<FilePermissionInfo> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.runFilesOperation(user, serverId, "servers:files:read", "files.permissions", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(z.object({ path: pathInputSchema }).strict(), input ?? {}, "La ruta no es válida");
      const resolved = resolveAllowedRemotePath(server, query.path, true);
      details.path = resolved.path.slice(0, 500);
      return connector.getPermissions(server, credentials, resolved);
    });
  }

  async listShares(user: User, serverId: string): Promise<SharedFolderInfo[]> {
    return this.runFilesOperation(user, serverId, "servers:files:read", "shares.list", {}, (connector, server, credentials) => connector.listShares(server, credentials));
  }

  async createFolder(user: User, serverId: string, input: { path: string }): Promise<FileChangeRequest> {
    return this.requestFileChange(user, serverId, "create_folder", input);
  }

  async createSharedFolder(user: User, serverId: string, input: FileChangeInput): Promise<FileChangeRequest> {
    return this.requestFileChange(user, serverId, "create_shared_folder", input);
  }

  async setPermissions(user: User, serverId: string, input: FileChangeInput): Promise<FileChangeRequest> {
    return this.requestFileChange(user, serverId, "set_permissions", input);
  }

  async listFileChanges(user: User): Promise<FileChangeRequest[]> {
    const canApproveAny = can(user, "servers:files:write") || can(user, "servers:shares:manage");
    return this.repository.listFileChanges({
      allowedServerIds: user.allowedServerIds,
      ...(canApproveAny ? {} : { requestedBy: user.id }),
    });
  }

  async decideFileChange(user: User, id: string, approve: boolean): Promise<FileChangeRequest> {
    if (!z.uuid().safeParse(id).success) throw new ValidationError("Identificador de solicitud no válido");
    const current = await this.repository.getFileChange(id, { allowedServerIds: user.allowedServerIds });
    if (!current) throw new MissingEntityError("Solicitud no encontrada");
    if (current.status !== "pending") throw new MissingEntityError("La solicitud ya fue revisada");
    const permission = fileChangePermission(current.operation);
    if (!can(user, permission)) throw new AccessError("No tienes permiso para revisar esta solicitud");
    if (current.requestedBy === user.id) throw new AccessError("Otra persona debe revisar tu solicitud");
    const decided = await this.repository.decideFileChange(id, { id: user.id, allowedServerIds: user.allowedServerIds }, approve ? "approved" : "rejected");
    if (!decided) throw new MissingEntityError("La solicitud ya fue revisada");
    if (!approve) {
      await this.repository.addAudit(user.id, "file.change.rejected", "file-change", id, { operation: current.operation, serverId: current.serverId });
      return decided;
    }
    await this.repository.addAudit(user.id, "file.change.approved", "file-change", id, { operation: current.operation, serverId: current.serverId });
    try {
      const result = await this.executeFileChange(user, decided, permission);
      const updated = await this.repository.getFileChange(id, { allowedServerIds: user.allowedServerIds });
      return updated ?? { ...decided, status: "succeeded", finishedAt: new Date().toISOString(), result: result.summary };
    } catch {
      const failed = await this.repository.getFileChange(id, { allowedServerIds: user.allowedServerIds });
      return failed ?? { ...decided, status: "failed", finishedAt: new Date().toISOString(), result: "No se pudo completar la operación" };
    }
  }

  async listCertificates(user: User, serverId: string): Promise<CertificateInfo[]> {
    return this.runInventoryOperation(user, serverId, "certificates.list", {}, (connector, server, credentials) => connector.listCertificates(server, credentials));
  }

  async listPackages(user: User, serverId: string, input: { filter?: string; limit?: number } = {}): Promise<PackageInfo[]> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.runInventoryOperation(user, serverId, "packages.list", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(packageQuerySchema, input ?? {}, "Los parámetros de paquetes no son válidos");
      const limit = query.limit ?? 100;
      details.limit = limit;
      details.filterApplied = Boolean(query.filter);
      return connector.listPackages(server, credentials, { ...(query.filter ? { filter: query.filter } : {}), limit });
    });
  }

  async pendingUpdates(user: User, serverId: string): Promise<PackageUpdate[]> {
    return this.runInventoryOperation(user, serverId, "packages.updates", {}, (connector, server, credentials) => connector.pendingUpdates(server, credentials));
  }

  async listFirewallRules(user: User, serverId: string, input: { limit?: number } = {}): Promise<FirewallRuleInfo[]> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.runInventoryOperation(user, serverId, "firewall.rules", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(z.object({ limit: inventoryLimitSchema }).strict(), input ?? {}, "El límite no es válido");
      const limit = query.limit ?? 100;
      details.limit = limit;
      return connector.listFirewallRules(server, credentials, limit);
    });
  }

  async listScheduledTasks(user: User, serverId: string, input: { limit?: number } = {}): Promise<ScheduledTaskInfo[]> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.runInventoryOperation(user, serverId, "scheduled_tasks.list", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(z.object({ limit: inventoryLimitSchema }).strict(), input ?? {}, "El límite no es válido");
      const limit = query.limit ?? 100;
      details.limit = limit;
      return connector.listScheduledTasks(server, credentials, limit);
    });
  }

  async iisInventory(user: User, serverId: string): Promise<IisInventory> {
    return this.runInventoryOperation(user, serverId, "iis.inventory", {}, async (connector, server, credentials) => {
      if (typeof connector.getIisInventory !== "function") return { supported: false, sites: [], appPools: [] };
      return connector.getIisInventory(server, credentials);
    });
  }

  async windowsDetails(user: User, serverId: string): Promise<WindowsDetails> {
    return this.runInventoryOperation(user, serverId, "windows.details", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsDetails !== "function") {
        return { supported: false, os: null, hardware: null, bios: null, licensing: [], physicalDisks: [] };
      }
      return connector.getWindowsDetails(server, credentials);
    });
  }

  async rebootRequired(user: User, serverId: string): Promise<RebootStatus> {
    return this.runInventoryOperation(user, serverId, "system.reboot_required", {}, (connector, server, credentials) => connector.rebootRequired(server, credentials));
  }

  async timeSync(user: User, serverId: string): Promise<TimeSyncStatus> {
    return this.runInventoryOperation(user, serverId, "system.time_sync", {}, (connector, server, credentials) => connector.timeSync(server, credentials));
  }

  async listConnections(user: User, serverId: string, input: { limit?: number } = {}): Promise<NetworkConnectionInfo[]> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.runInventoryOperation(user, serverId, "network.connections", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(z.object({ limit: inventoryLimitSchema }).strict(), input ?? {}, "El límite no es válido");
      const limit = query.limit ?? 100;
      details.limit = limit;
      return connector.listConnections(server, credentials, limit);
    });
  }

  async searchAudit(user: User, input: AuditSearchInput = {}) {
    this.require(user, "audit:read");
    const query = parseDiagnostic(auditSearchSchema, input ?? {}, "Los filtros de auditoría no son válidos");
    const limit = query.limit ?? 100;
    const filter = auditFilterFromSearch(query);
    const term = query.actor?.toLowerCase();
    const events = await this.repository.listAudit(limit, filter);
    const filtered = events.filter((event) => {
      if (query.eventType && event.eventType !== query.eventType) return false;
      if (query.targetType && event.targetType !== query.targetType) return false;
      if (query.targetId && event.targetId !== query.targetId) return false;
      if (term && !`${event.email ?? ""} ${event.displayName ?? ""} ${event.id}`.toLowerCase().includes(term)) return false;
      const time = Date.parse(event.createdAt);
      if (query.from && time < Date.parse(query.from)) return false;
      if (query.to && time > Date.parse(query.to)) return false;
      return true;
    }).slice(0, limit);
    await this.repository.addAudit(user.id, "audit.searched", "audit", undefined, {
      limit,
      filtered: Boolean(query.eventType || query.actor || query.targetType || query.targetId || query.from || query.to),
    });
    return filtered.map(({ details, ...event }) => ({ ...event, detailsJson: JSON.stringify(details ?? {}) }));
  }

  async exportAudit(user: User, input: AuditExportInput = {}) {
    this.require(user, "audit:read");
    const format = input.format ?? "jsonl";
    const limit = Math.min(Math.max(input.limit ?? 1000, 1), 5000);
    const filter: AuditFilter = {
      ...(input.eventType ? { eventType: input.eventType } : {}),
      ...(input.actor ? { actor: input.actor } : {}),
      ...(input.targetType ? { targetType: input.targetType } : {}),
      ...(input.targetId ? { targetId: input.targetId } : {}),
      ...(input.from ? { from: input.from } : {}),
      ...(input.to ? { to: input.to } : {}),
    };
    const events = typeof this.repository.listAuditForExport === "function"
      ? await this.repository.listAuditForExport(filter, limit)
      : (await this.repository.listAudit(limit, filter)).slice().reverse();
    await this.repository.addAudit(user.id, "audit.exported", "audit", undefined, {
      format,
      limit,
      filtered: Boolean(input.eventType || input.actor || input.targetType || input.targetId || input.from || input.to),
      exported: events.length,
    });
    return { format, events, truncated: events.length >= limit };
  }

  async verifyAudit(user: User): Promise<AuditVerification> {
    this.require(user, "audit:read");
    const events = typeof this.repository.listAuditForExport === "function"
      ? await this.repository.listAuditForExport({}, 50000)
      : (await this.repository.listAudit(50000)).slice().reverse();
    const result = verifyAuditChainEntries(events);
    await this.repository.addAudit(user.id, "audit.chain.verified", "audit", undefined, {
      valid: result.valid,
      checked: result.checked,
      brokenAt: result.brokenAt,
      reason: result.reason,
    });
    return result;
  }

  async listOperationCatalog(user: User) {
    this.require(user, "servers:read");
    return operationCatalog.map((operation) => ({
      id: operation.id,
      version: operation.version,
      title: operation.title,
      description: operation.description,
      os: operation.os,
      connector: operation.connector,
      permission: operation.permission,
      risk: operation.risk,
      requiresApproval: operation.requiresApproval,
      supportsDryRun: operation.supportsDryRun,
      timeoutMs: operation.timeoutMs,
      maxAttempts: operation.maxAttempts,
      supportsRollback: operationSupportsRollback(operation.id),
      allowed: can(user, operation.permission),
      paramsSchema: z.toJSONSchema(operation.schema),
    }));
  }

  async listOperations(user: User): Promise<OperationRequest[]> {
    this.require(user, "servers:read");
    return this.repository.listOperations({
      allowedServerIds: user.allowedServerIds,
      ...(can(user, "actions:approve") ? {} : { requestedBy: user.id }),
    });
  }

  async getOperation(user: User, id: string): Promise<OperationRequest> {
    this.require(user, "servers:read");
    const operation = await this.repository.getOperation(id, {
      allowedServerIds: user.allowedServerIds,
      ...(can(user, "actions:approve") ? {} : { requestedBy: user.id }),
    });
    if (!operation) throw new MissingEntityError("Solicitud de operación no encontrada");
    return operation;
  }

  async listOperationWindows(user: User): Promise<OperationWindow[]> {
    this.require(user, "servers:read");
    const windows = await this.repository.listOperationWindows();
    return windows.filter((window) => window.serverId === null || user.allowedServerIds === null || user.allowedServerIds.includes(window.serverId));
  }

  async createOperationWindow(user: User, input: { name: string; kind: string; serverId?: string | null; startsAt: string; endsAt: string }): Promise<OperationWindow> {
    this.require(user, "settings:manage");
    const name = typeof input.name === "string" ? input.name.trim() : "";
    if (!name || name.length > 120) throw new ValidationError("El nombre de la ventana es obligatorio y no puede superar 120 caracteres");
    if (input.kind !== "maintenance" && input.kind !== "freeze") throw new ValidationError("El tipo de ventana no es válido");
    const startsAt = new Date(input.startsAt);
    const endsAt = new Date(input.endsAt);
    if (Number.isNaN(startsAt.getTime()) || Number.isNaN(endsAt.getTime())) throw new ValidationError("Las fechas de la ventana no son válidas");
    if (endsAt.getTime() <= startsAt.getTime()) throw new ValidationError("La ventana debe terminar después de iniciar");
    if (endsAt.getTime() - startsAt.getTime() > 90 * 24 * 60 * 60 * 1000) throw new ValidationError("La ventana no puede superar 90 días");
    const serverId = input.serverId ?? null;
    if (serverId) {
      const server = await this.repository.getServer(serverId);
      if (!server) throw new MissingEntityError("Servidor no encontrado");
      if (user.allowedServerIds !== null && !user.allowedServerIds.includes(serverId)) throw new AccessError("La ventana está fuera de tu alcance");
    }
    const created = await this.repository.createOperationWindow({
      name,
      kind: input.kind,
      serverId,
      startsAt,
      endsAt,
      createdBy: user.id,
    });
    await this.repository.addAudit(user.id, "operation.window.created", "operation_window", created.id, {
      name: created.name,
      kind: created.kind,
      serverId: created.serverId,
      startsAt: created.startsAt,
      endsAt: created.endsAt,
    });
    return created;
  }

  async deleteOperationWindow(user: User, id: string): Promise<boolean> {
    this.require(user, "settings:manage");
    const deleted = await this.repository.deleteOperationWindow(id);
    if (!deleted) throw new MissingEntityError("Ventana de operación no encontrada");
    await this.repository.addAudit(user.id, "operation.window.deleted", "operation_window", id);
    return true;
  }

  private async ensureOperationAllowed(serverId: string, at: Date, breakGlass: boolean): Promise<void> {
    if (breakGlass) return;
    const windows = (await this.repository.listOperationWindows()).filter((window) => window.serverId === null || window.serverId === serverId);
    const active = windows.filter((window) => new Date(window.startsAt).getTime() <= at.getTime() && at.getTime() < new Date(window.endsAt).getTime());
    const freeze = active.find((window) => window.kind === "freeze");
    if (freeze) throw new ValidationError(`Operación bloqueada por congelamiento activo: ${freeze.name}`);
    const maintenance = windows.filter((window) => window.kind === "maintenance");
    if (maintenance.length > 0 && !active.some((window) => window.kind === "maintenance")) {
      throw new ValidationError("No hay una ventana de mantenimiento activa para este servidor");
    }
  }

  private operationConnector(server: ServerRecord, operationId: OperationId): ServerOperationConnector {
    if (!this.connectors[server.connector]) throw new ConnectorError("La operación no está disponible para este servidor");
    const connector = this.connectors[server.connector] as unknown as Partial<ServerOperationConnector>;
    let supported = false;
    if (operationId.startsWith("windows.service.")) {
      supported = typeof connector.getWindowsServiceState === "function"
        && (operationId === "windows.service.control"
          ? typeof connector.setWindowsServiceState === "function"
          : typeof connector.setWindowsServiceStartupType === "function");
    } else if (operationId === "windows.firewall.rule.delete") {
      supported = typeof connector.firewallRuleExists === "function"
        && typeof connector.getFirewallRuleSnapshot === "function"
        && typeof connector.deleteFirewallRule === "function"
        && typeof connector.restoreFirewallRule === "function";
    } else if (operationId === "windows.firewall.rule.create") {
      supported = typeof connector.firewallRuleExists === "function"
        && typeof connector.createFirewallRule === "function"
        && typeof connector.deleteFirewallRule === "function";
    } else if (operationId === "windows.local_group.member.add" || operationId === "windows.local_group.member.remove") {
      supported = typeof connector.getLocalGroupMemberState === "function" && typeof connector.setLocalGroupMember === "function";
    } else if (operationId === "windows.local_user.set_enabled") {
      supported = typeof connector.getLocalUserEnabledState === "function" && typeof connector.setLocalUserEnabled === "function";
    } else if (operationId === "windows.rdp.set_enabled") {
      supported = typeof connector.getRdpEnabledState === "function" && typeof connector.setRdpEnabled === "function";
    } else if (operationId === "windows.iis.site.set_state") {
      supported = typeof connector.getIisSiteState === "function" && typeof connector.setIisSiteState === "function";
    } else if (operationId === "windows.iis.app_pool.set_state") {
      supported = typeof connector.getIisAppPoolState === "function" && typeof connector.setIisAppPoolState === "function";
    } else if (operationId === "windows.iis.app_pool.recycle") {
      supported = typeof connector.getIisAppPoolState === "function" && typeof connector.recycleIisAppPool === "function";
    } else if (operationId === "windows.firewall.rule.update") {
      supported = typeof connector.firewallRuleExists === "function"
        && typeof connector.getFirewallRuleSnapshot === "function"
        && typeof connector.updateFirewallRule === "function"
        && typeof connector.restoreFirewallRule === "function";
    } else if (operationId === "windows.firewall.rule.set_enabled") {
      supported = typeof connector.getFirewallRuleState === "function"
        && typeof connector.setFirewallRuleEnabled === "function"
        && typeof connector.getFirewallRuleSnapshot === "function";
    } else if (operationId === "windows.scheduled_task.run") {
      supported = typeof connector.getScheduledTaskRunState === "function" && typeof connector.runScheduledTask === "function";
    } else if (operationId === "windows.process.terminate") {
      supported = typeof connector.getWindowsProcessState === "function" && typeof connector.terminateWindowsProcess === "function";
    } else if (operationId === "windows.update.install") {
      supported = typeof connector.getWindowsUpdateStatus === "function" && typeof connector.installWindowsUpdates === "function";
    } else if (operationId === "windows.scheduled_task.create" || operationId === "windows.scheduled_task.update" || operationId === "windows.scheduled_task.delete") {
      supported = typeof connector.getScheduledTaskSnapshot === "function"
        && typeof connector.registerScheduledTask === "function"
        && typeof connector.unregisterScheduledTask === "function"
        && typeof connector.restoreScheduledTask === "function";
    } else if (operationId === "windows.scheduled_task.set_enabled") {
      supported = typeof connector.getScheduledTaskState === "function" && typeof connector.setScheduledTaskEnabled === "function";
    } else if (operationId === "linux.sysctl.set") {
      supported = typeof connector.getSysctlValue === "function" && typeof connector.setSysctlValue === "function";
    } else if (operationId === "linux.systemd.unit.set_enabled") {
      supported = typeof connector.getSystemdUnitEnabledState === "function" && typeof connector.setSystemdUnitEnabled === "function";
    } else if (operationId === "linux.systemd.unit.set_active") {
      supported = typeof connector.getSystemdUnitActiveState === "function" && typeof connector.setSystemdUnitActive === "function";
    }
    if (!supported) throw new ConnectorError("El conector no admite operaciones controladas");
    return connector as ServerOperationConnector;
  }

  private operationRequestedValue(operationId: OperationId, params: Record<string, unknown>, currentValue?: string | boolean): string | boolean {
    if (operationId === "linux.sysctl.set") return String(params.value);
    if (operationId === "linux.systemd.unit.set_active") return String(params.action) !== "stop";
    if (operationId === "windows.service.control") return String(params.action) === "stop" ? "stopped" : "running";
    if (operationId === "windows.service.set_start_mode") return String(params.startupType);
    if (operationId === "windows.firewall.rule.update") {
      const [currentAction, currentProfile] = String(currentValue ?? "").split("|");
      const nextAction = params.action !== undefined ? String(params.action) : currentAction;
      const nextProfile = params.profile !== undefined ? String(params.profile) : currentProfile;
      return `${nextAction}|${nextProfile}`;
    }
    if (operationId === "windows.firewall.rule.create") return "present";
    if (operationId === "windows.firewall.rule.delete") return "absent";
    if (operationId === "windows.local_group.member.add") return true;
    if (operationId === "windows.local_group.member.remove") return false;
    if (operationId === "windows.scheduled_task.run") return "available";
    if (operationId === "windows.scheduled_task.create" || operationId === "windows.scheduled_task.update") return "present";
    if (operationId === "windows.scheduled_task.delete") return "absent";
    if (operationId === "windows.process.terminate") return "absent";
    if (operationId === "windows.update.install") return "installed";
    if (operationId === "windows.iis.site.set_state" || operationId === "windows.iis.app_pool.set_state") return String(params.state);
    if (operationId === "windows.iis.app_pool.recycle") return "started";
    return Boolean(params.enabled);
  }

  private criticalFirewallPorts(serverPort: number): number[] {
    return [...new Set([serverPort, 3389, 5985, 5986])];
  }

  private portSpecCoversCritical(spec: string | null | undefined, criticalPorts: number[]): boolean {
    const value = (spec ?? "").trim();
    if (!value || value === "*" || value.toLowerCase() === "any") return true;
    return value.split(",").some((part) => {
      const trimmed = part.trim();
      if (/^\d+$/.test(trimmed)) return criticalPorts.includes(Number(trimmed));
      const range = trimmed.match(/^(\d+)-(\d+)$/);
      if (!range) return false;
      const start = Number(range[1]);
      const end = Number(range[2]);
      return criticalPorts.some((port) => port >= start && port <= end);
    });
  }

  private firewallRuleCoversCriticalInbound(snapshot: FirewallRuleSnapshot, serverPort: number): boolean {
    const direction = (snapshot.direction ?? "").toLowerCase();
    const protocol = (snapshot.protocol ?? "").toLowerCase();
    if (!direction.includes("inbound")) return false;
    if (protocol && !protocol.includes("tcp") && !protocol.includes("any")) return false;
    return this.portSpecCoversCritical(snapshot.localPort, this.criticalFirewallPorts(serverPort));
  }

  private isCriticalFirewallAllowRule(snapshot: FirewallRuleSnapshot, serverPort: number): boolean {
    const action = (snapshot.action ?? "").toLowerCase();
    return action === "allow" && this.firewallRuleCoversCriticalInbound(snapshot, serverPort);
  }

  private assertSafeFirewallContext(operationId: OperationId, params: Record<string, unknown>, state: { snapshot?: unknown }, serverPort: number): void {
    if (operationId === "windows.firewall.rule.create") {
      const direction = String(params.direction);
      const action = String(params.action);
      const protocol = String(params.protocol);
      if (direction === "inbound" && action === "block" && (protocol === "tcp" || protocol === "udp")) {
        const localPort = params.localPort === undefined ? undefined : String(params.localPort);
        if (!localPort) throw new ValidationError("Una regla de bloqueo entrante debe indicar un puerto local concreto");
        if (this.portSpecCoversCritical(localPort, this.criticalFirewallPorts(serverPort))) {
          throw new ValidationError("No se puede crear una regla de bloqueo entrante que cubra un puerto de acceso crítico (WinRM/RDP)");
        }
      }
      return;
    }
    if (operationId === "windows.firewall.rule.update") {
      const snapshot = state.snapshot as FirewallRuleSnapshot | undefined;
      if (snapshot && params.action === "block" && this.firewallRuleCoversCriticalInbound(snapshot, serverPort)) {
        throw new ValidationError("No se puede cambiar a bloqueo una regla que cubre un puerto de acceso crítico (WinRM/RDP)");
      }
      return;
    }
    if (operationId === "windows.firewall.rule.set_enabled" && params.enabled === false) {
      const snapshot = state.snapshot as FirewallRuleSnapshot | undefined;
      if (snapshot && this.isCriticalFirewallAllowRule(snapshot, serverPort)) {
        throw new ValidationError("No se puede deshabilitar una regla que permite un puerto de acceso crítico (WinRM/RDP)");
      }
      return;
    }
    if (operationId === "windows.firewall.rule.delete") {
      const snapshot = state.snapshot as FirewallRuleSnapshot | undefined;
      if (snapshot && this.isCriticalFirewallAllowRule(snapshot, serverPort)) {
        throw new ValidationError("No se puede eliminar una regla que permite un puerto de acceso crítico (WinRM/RDP)");
      }
    }
  }

  private async readOperationState(connector: ServerOperationConnector, server: ServerRecord, credentials: ServerCredentials, operationId: OperationId, params: Record<string, unknown>) {
    if (operationId === "windows.firewall.rule.delete") {
      const ruleName = String(params.ruleName);
      if (typeof connector.firewallRuleExists !== "function") throw new ConnectorError("El conector no admite eliminación de reglas de firewall");
      const state = await connector.firewallRuleExists(server, credentials, ruleName);
      if (state.count > 1) throw new Error(`El nombre de la regla de firewall "${ruleName}" es ambiguo`);
      if (!state.exists) return { value: "absent", target: `firewall:${ruleName}` };
      if (typeof connector.getFirewallRuleSnapshot !== "function") throw new ConnectorError("El conector no admite snapshots de firewall");
      const snapshot = await connector.getFirewallRuleSnapshot(server, credentials, ruleName);
      return { value: "present", target: `firewall:${ruleName}`, snapshot };
    }
    if (operationId === "windows.update.install") {
      const kbArticleIds = Array.isArray(params.kbArticleIds) ? params.kbArticleIds.map((value) => String(value).toUpperCase()) : [];
      if (typeof connector.getWindowsUpdateStatus !== "function") throw new ConnectorError("El conector no admite Windows Update");
      const status = await connector.getWindowsUpdateStatus(server, credentials, kbArticleIds);
      const allPending = kbArticleIds.every((kb) => {
        const entry = status.updates.find((item) => item.kb.toUpperCase() === kb.toUpperCase());
        return entry?.pending === true && entry.installed !== true;
      });
      const allInstalled = kbArticleIds.every((kb) => {
        const entry = status.updates.find((item) => item.kb.toUpperCase() === kb.toUpperCase());
        return entry?.installed === true && entry.pending !== true;
      });
      const value = allPending ? "pending" : allInstalled ? "installed" : "mixed";
      return { value, target: `windows_update:${kbArticleIds.join(",")}`, snapshot: { updates: status.updates } };
    }
    if (operationId === "windows.scheduled_task.create" || operationId === "windows.scheduled_task.update" || operationId === "windows.scheduled_task.delete") {
      const taskName = String(params.taskName);
      const taskPath = String(params.taskPath);
      if (typeof connector.getScheduledTaskSnapshot !== "function") throw new ConnectorError("El conector no admite snapshots de tareas programadas");
      const snapshot = await connector.getScheduledTaskSnapshot(server, credentials, taskName, taskPath);
      return { value: snapshot.exists ? "present" : "absent", target: `scheduled_task:${taskPath}${taskName}`, snapshot };
    }
    if (operationId === "windows.process.terminate") {
      const pid = Number(params.pid);
      if (typeof connector.getWindowsProcessState !== "function") throw new ConnectorError("El conector no admite procesos de Windows");
      const state = await connector.getWindowsProcessState(server, credentials, pid);
      return { value: state.exists ? "present" : "absent", target: `process:${pid}`, snapshot: { name: state.name } };
    }
    if (operationId === "windows.scheduled_task.run") {
      const taskName = String(params.taskName);
      const taskPath = String(params.taskPath);
      if (typeof connector.getScheduledTaskRunState !== "function") throw new ConnectorError("El conector no admite ejecución de tareas programadas");
      const state = await connector.getScheduledTaskRunState(server, credentials, taskName, taskPath);
      const available = state.enabled && state.state !== "Disabled";
      return { value: available ? "available" : "disabled", target: `scheduled_task:${taskPath}${taskName}` };
    }
    if (operationId === "windows.iis.site.set_state") {
      const siteName = String(params.siteName);
      if (typeof connector.getIisSiteState !== "function") throw new ConnectorError("El conector no admite sitios IIS");
      const state = await connector.getIisSiteState(server, credentials, siteName);
      if (!["started", "stopped"].includes(state.state)) throw new Error(`El sitio IIS ${siteName} está en estado ${state.state} y no se puede operar de forma reversible`);
      return { value: state.state as string | boolean, target: `iis_site:${siteName}` };
    }
    if (operationId === "windows.iis.app_pool.set_state" || operationId === "windows.iis.app_pool.recycle") {
      const appPoolName = String(params.appPoolName);
      if (typeof connector.getIisAppPoolState !== "function") throw new ConnectorError("El conector no admite pools IIS");
      const state = await connector.getIisAppPoolState(server, credentials, appPoolName);
      if (!["started", "stopped"].includes(state.state)) throw new Error(`El pool IIS ${appPoolName} está en estado ${state.state} y no se puede operar de forma reversible`);
      return { value: state.state as string | boolean, target: `iis_app_pool:${appPoolName}` };
    }
    if (operationId === "windows.local_user.set_enabled") {
      const userName = String(params.userName);
      if (typeof connector.getLocalUserEnabledState !== "function") throw new ConnectorError("El conector no admite usuarios locales de Windows");
      const state = await connector.getLocalUserEnabledState(server, credentials, userName);
      return { value: state.enabled as string | boolean, target: `local_user:${userName}` };
    }
    if (operationId === "windows.rdp.set_enabled") {
      if (typeof connector.getRdpEnabledState !== "function") throw new ConnectorError("El conector no admite configuración RDP");
      const state = await connector.getRdpEnabledState(server, credentials);
      return { value: state.enabled as string | boolean, target: "rdp" };
    }
    if (operationId === "windows.firewall.rule.create") {
      const ruleName = String(params.ruleName);
      if (typeof connector.firewallRuleExists !== "function") throw new ConnectorError("El conector no admite creación de reglas de firewall");
      const state = await connector.firewallRuleExists(server, credentials, ruleName);
      if (state.count > 1) throw new Error(`El nombre de la regla de firewall "${ruleName}" es ambiguo`);
      return { value: state.exists ? "present" : "absent", target: `firewall:${ruleName}` };
    }
    if (operationId === "windows.local_group.member.add" || operationId === "windows.local_group.member.remove") {
      const groupKey = String(params.group) as keyof typeof windowsLocalGroupSids;
      const groupSid = windowsLocalGroupSids[groupKey];
      if (!groupSid) throw new ConnectorError("Grupo local no permitido");
      const member = String(params.member);
      if (typeof connector.getLocalGroupMemberState !== "function") throw new ConnectorError("El conector no admite grupos locales de Windows");
      const state = await connector.getLocalGroupMemberState(server, credentials, groupSid, member);
      return { value: state.present as string | boolean, target: `local_group:${groupKey}:${member}` };
    }
    if (operationId === "windows.service.control" || operationId === "windows.service.set_start_mode") {
      const serviceName = String(params.serviceName);
      if (typeof connector.getWindowsServiceState !== "function") throw new ConnectorError("El conector no admite servicios de Windows");
      const state = await connector.getWindowsServiceState(server, credentials, serviceName);
      if (operationId === "windows.service.control") {
        if (!["running", "stopped"].includes(state.status)) {
          throw new Error(`El servicio ${serviceName} está en estado ${state.status} y no se puede operar de forma reversible`);
        }
        if (params.action === "restart" && state.status !== "running") {
          throw new Error(`No se puede reiniciar el servicio ${serviceName} porque no está en ejecución`);
        }
        return { value: state.status as string | boolean, target: `service:${serviceName}` };
      }
      if (!["automatic", "manual", "disabled"].includes(state.startMode)) {
        throw new Error(`El servicio ${serviceName} tiene un modo de inicio no reversible`);
      }
      return { value: state.startMode as string | boolean, target: `service:${serviceName}` };
    }
    if (operationId === "windows.firewall.rule.update") {
      const ruleName = String(params.ruleName);
      if (typeof connector.firewallRuleExists !== "function") throw new ConnectorError("El conector no admite actualización de reglas de firewall");
      const state = await connector.firewallRuleExists(server, credentials, ruleName);
      if (state.count > 1) throw new Error(`El nombre de la regla de firewall "${ruleName}" es ambiguo`);
      if (!state.exists) return { value: "absent", target: `firewall:${ruleName}` };
      if (typeof connector.getFirewallRuleSnapshot !== "function") throw new ConnectorError("El conector no admite snapshots de firewall");
      const snapshot = await connector.getFirewallRuleSnapshot(server, credentials, ruleName);
      const action = (snapshot.action ?? "").toLowerCase();
      const profile = (snapshot.profile ?? "").toLowerCase();
      return { value: `${action}|${profile}`, target: `firewall:${ruleName}`, snapshot };
    }
    if (operationId === "windows.firewall.rule.set_enabled") {
      const ruleName = String(params.ruleName);
      if (typeof connector.getFirewallRuleState !== "function") throw new ConnectorError("El conector no admite firewall de Windows");
      if (typeof connector.getFirewallRuleSnapshot !== "function") throw new ConnectorError("El conector no admite snapshots de firewall");
      const state = await connector.getFirewallRuleState(server, credentials, ruleName);
      const snapshot = await connector.getFirewallRuleSnapshot(server, credentials, ruleName);
      return { value: state.enabled as string | boolean, target: `firewall:${ruleName}`, snapshot };
    }
    if (operationId === "windows.scheduled_task.set_enabled") {
      const taskName = String(params.taskName);
      const taskPath = String(params.taskPath);
      if (typeof connector.getScheduledTaskState !== "function") throw new ConnectorError("El conector no admite tareas programadas de Windows");
      const state = await connector.getScheduledTaskState(server, credentials, taskName, taskPath);
      return { value: state.enabled as string | boolean, target: `scheduled_task:${taskPath}${taskName}` };
    }
    if (operationId === "linux.sysctl.set") {
      const key = String(params.key);
      if (typeof connector.getSysctlValue !== "function") throw new ConnectorError("El conector no admite sysctl");
      const state = await connector.getSysctlValue(server, credentials, key);
      return { value: state.value, target: `sysctl:${key}` };
    }
    if (operationId === "linux.systemd.unit.set_enabled") {
      const unitName = String(params.unitName);
      if (typeof connector.getSystemdUnitEnabledState !== "function") throw new ConnectorError("El conector no admite systemd");
      const state = await connector.getSystemdUnitEnabledState(server, credentials, unitName);
      if (!["enabled", "disabled"].includes(state.state)) {
        throw new Error(`La unidad ${unitName} está en estado ${state.state} y no se puede activar/desactivar de forma reversible`);
      }
      return { value: state.enabled as string | boolean, target: `systemd:${unitName}` };
    }
    if (operationId === "linux.systemd.unit.set_active") {
      const unitName = String(params.unitName);
      if (typeof connector.getSystemdUnitActiveState !== "function") throw new ConnectorError("El conector no admite systemd");
      const state = await connector.getSystemdUnitActiveState(server, credentials, unitName);
      if (!["active", "inactive"].includes(state.state)) {
        throw new Error(`La unidad ${unitName} está en estado ${state.state} y no se puede operar de forma reversible`);
      }
      if (params.action === "reload" && !state.active) {
        throw new Error(`No se puede recargar la unidad ${unitName} porque no está activa`);
      }
      return { value: state.active as string | boolean, target: `systemd:${unitName}` };
    }
    throw new ConnectorError("Operación no soportada");
  }

  private scheduledTaskDefinitionFromParams(params: Record<string, unknown>): ScheduledTaskDefinition {
    return {
      taskName: String(params.taskName),
      taskPath: String(params.taskPath),
      program: String(params.program),
      arguments: typeof params.arguments === "string" && params.arguments.trim() ? params.arguments.trim() : null,
      triggerType: params.triggerType === "daily" ? "daily" : "startup",
      startTime: typeof params.startTime === "string" && params.startTime.trim() ? params.startTime.trim() : null,
    };
  }

  private async applyOperationState(connector: ServerOperationConnector, server: ServerRecord, credentials: ServerCredentials, operationId: OperationId, params: Record<string, unknown>, value: string | boolean, revert = false, stateSnapshot?: unknown) {
    if (operationId === "windows.firewall.rule.delete") {
      const ruleName = String(params.ruleName);
      if (revert) {
        if (!stateSnapshot || typeof stateSnapshot !== "object") throw new ConnectorError("No hay snapshot para revertir la regla de firewall");
        if (typeof connector.restoreFirewallRule !== "function") throw new ConnectorError("El conector no admite restauración de reglas de firewall");
        await connector.restoreFirewallRule(server, credentials, stateSnapshot as FirewallRuleSnapshot);
        return;
      }
      if (typeof connector.deleteFirewallRule !== "function") throw new ConnectorError("El conector no admite eliminación de reglas de firewall");
      await connector.deleteFirewallRule(server, credentials, ruleName);
      return;
    }
    if (operationId === "windows.process.terminate") {
      if (revert) return;
      if (typeof connector.terminateWindowsProcess !== "function") throw new ConnectorError("El conector no admite procesos de Windows");
      await connector.terminateWindowsProcess(server, credentials, Number(params.pid), String(params.processName));
      return;
    }
    if (operationId === "windows.update.install") {
      if (revert) return;
      const kbArticleIds = Array.isArray(params.kbArticleIds) ? params.kbArticleIds.map((value) => String(value).toUpperCase()) : [];
      if (typeof connector.installWindowsUpdates !== "function") throw new ConnectorError("El conector no admite Windows Update");
      await connector.installWindowsUpdates(server, credentials, kbArticleIds);
      return;
    }
    if (operationId === "windows.scheduled_task.create") {
      const taskName = String(params.taskName);
      const taskPath = String(params.taskPath);
      if (revert) {
        if (value === "present") return;
        if (typeof connector.unregisterScheduledTask !== "function") throw new ConnectorError("El conector no admite eliminación de tareas programadas");
        await connector.unregisterScheduledTask(server, credentials, taskName, taskPath);
        return;
      }
      if (typeof connector.registerScheduledTask !== "function") throw new ConnectorError("El conector no admite registro de tareas programadas");
      await connector.registerScheduledTask(server, credentials, this.scheduledTaskDefinitionFromParams(params), false);
      return;
    }
    if (operationId === "windows.scheduled_task.update") {
      const taskName = String(params.taskName);
      const taskPath = String(params.taskPath);
      if (revert) {
        const snapshot = stateSnapshot as ScheduledTaskSnapshot | undefined;
        if (!snapshot?.xml) throw new ConnectorError("No hay snapshot XML para revertir la tarea programada");
        if (typeof connector.restoreScheduledTask !== "function") throw new ConnectorError("El conector no admite restauración de tareas programadas");
        await connector.restoreScheduledTask(server, credentials, taskName, taskPath, snapshot.xml);
        return;
      }
      if (typeof connector.registerScheduledTask !== "function") throw new ConnectorError("El conector no admite registro de tareas programadas");
      await connector.registerScheduledTask(server, credentials, this.scheduledTaskDefinitionFromParams(params), true);
      return;
    }
    if (operationId === "windows.scheduled_task.delete") {
      const taskName = String(params.taskName);
      const taskPath = String(params.taskPath);
      if (revert) {
        const snapshot = stateSnapshot as ScheduledTaskSnapshot | undefined;
        if (!snapshot?.xml) throw new ConnectorError("No hay snapshot XML para revertir la tarea programada");
        if (typeof connector.restoreScheduledTask !== "function") throw new ConnectorError("El conector no admite restauración de tareas programadas");
        await connector.restoreScheduledTask(server, credentials, taskName, taskPath, snapshot.xml);
        return;
      }
      if (typeof connector.unregisterScheduledTask !== "function") throw new ConnectorError("El conector no admite eliminación de tareas programadas");
      await connector.unregisterScheduledTask(server, credentials, taskName, taskPath);
      return;
    }
    if (operationId === "windows.scheduled_task.run") {
      if (revert) return;
      if (typeof connector.runScheduledTask !== "function") throw new ConnectorError("El conector no admite ejecución de tareas programadas");
      await connector.runScheduledTask(server, credentials, String(params.taskName), String(params.taskPath));
      return;
    }
    if (operationId === "windows.iis.site.set_state") {
      if (typeof connector.setIisSiteState !== "function") throw new ConnectorError("El conector no admite sitios IIS");
      const state = String(value);
      if (state !== "started" && state !== "stopped") throw new ConnectorError("Estado de sitio IIS no válido");
      await connector.setIisSiteState(server, credentials, String(params.siteName), state);
      return;
    }
    if (operationId === "windows.iis.app_pool.recycle") {
      if (revert) return;
      if (typeof connector.recycleIisAppPool !== "function") throw new ConnectorError("El conector no admite reciclaje de pools IIS");
      await connector.recycleIisAppPool(server, credentials, String(params.appPoolName));
      return;
    }
    if (operationId === "windows.iis.app_pool.set_state") {
      if (typeof connector.setIisAppPoolState !== "function") throw new ConnectorError("El conector no admite pools IIS");
      const state = String(value);
      if (state !== "started" && state !== "stopped") throw new ConnectorError("Estado de pool IIS no válido");
      await connector.setIisAppPoolState(server, credentials, String(params.appPoolName), state);
      return;
    }
    if (operationId === "windows.local_user.set_enabled") {
      if (typeof connector.setLocalUserEnabled !== "function") throw new ConnectorError("El conector no admite usuarios locales de Windows");
      await connector.setLocalUserEnabled(server, credentials, String(params.userName), value === true);
      return;
    }
    if (operationId === "windows.rdp.set_enabled") {
      if (typeof connector.setRdpEnabled !== "function") throw new ConnectorError("El conector no admite configuración RDP");
      await connector.setRdpEnabled(server, credentials, value === true);
      return;
    }
    if (operationId === "windows.firewall.rule.create") {
      const ruleName = String(params.ruleName);
      if (revert) {
        if (value === "present") return;
        if (typeof connector.deleteFirewallRule !== "function") throw new ConnectorError("El conector no admite eliminación de reglas de firewall");
        await connector.deleteFirewallRule(server, credentials, ruleName);
        return;
      }
      if (typeof connector.createFirewallRule !== "function") throw new ConnectorError("El conector no admite creación de reglas de firewall");
      await connector.createFirewallRule(server, credentials, {
        ruleName,
        direction: String(params.direction) as "inbound" | "outbound",
        action: String(params.action) as "allow" | "block",
        protocol: String(params.protocol) as "tcp" | "udp" | "icmpv4",
        ...(params.localPort !== undefined ? { localPort: String(params.localPort) } : {}),
        profile: String(params.profile) as "any" | "domain" | "private" | "public",
      });
      return;
    }
    if (operationId === "windows.local_group.member.add" || operationId === "windows.local_group.member.remove") {
      const groupKey = String(params.group) as keyof typeof windowsLocalGroupSids;
      const groupSid = windowsLocalGroupSids[groupKey];
      if (!groupSid) throw new ConnectorError("Grupo local no permitido");
      if (typeof connector.setLocalGroupMember !== "function") throw new ConnectorError("El conector no admite grupos locales de Windows");
      await connector.setLocalGroupMember(server, credentials, groupSid, String(params.member), value === true);
      return;
    }
    if (operationId === "windows.service.control") {
      if (typeof connector.setWindowsServiceState !== "function") throw new ConnectorError("El conector no admite servicios de Windows");
      const action = revert ? (value === "running" ? "start" : "stop") : String(params.action);
      if (action !== "start" && action !== "stop" && action !== "restart") throw new ConnectorError("Acción de servicio no válida");
      await connector.setWindowsServiceState(server, credentials, String(params.serviceName), action);
      return;
    }
    if (operationId === "windows.service.set_start_mode") {
      if (typeof connector.setWindowsServiceStartupType !== "function") throw new ConnectorError("El conector no admite servicios de Windows");
      const startupType = String(value);
      if (startupType !== "automatic" && startupType !== "manual" && startupType !== "disabled") throw new ConnectorError("Tipo de inicio del servicio no válido");
      await connector.setWindowsServiceStartupType(server, credentials, String(params.serviceName), startupType);
      return;
    }
    if (operationId === "windows.firewall.rule.update") {
      const ruleName = String(params.ruleName);
      if (revert) {
        if (!stateSnapshot || typeof stateSnapshot !== "object") throw new ConnectorError("No hay snapshot para revertir la regla de firewall");
        if (typeof connector.restoreFirewallRule !== "function") throw new ConnectorError("El conector no admite restauración de reglas de firewall");
        await connector.restoreFirewallRule(server, credentials, stateSnapshot as FirewallRuleSnapshot);
        return;
      }
      if (typeof connector.updateFirewallRule !== "function") throw new ConnectorError("El conector no admite actualización de reglas de firewall");
      await connector.updateFirewallRule(server, credentials, ruleName, {
        ...(params.action !== undefined ? { action: params.action as "allow" | "block" } : {}),
        ...(params.profile !== undefined ? { profile: params.profile as "any" | "domain" | "private" | "public" } : {}),
      });
      return;
    }
    if (operationId === "windows.firewall.rule.set_enabled") {
      if (typeof connector.setFirewallRuleEnabled !== "function") throw new ConnectorError("El conector no admite firewall de Windows");
      await connector.setFirewallRuleEnabled(server, credentials, String(params.ruleName), value === true);
      return;
    }
    if (operationId === "windows.scheduled_task.set_enabled") {
      if (typeof connector.setScheduledTaskEnabled !== "function") throw new ConnectorError("El conector no admite tareas programadas de Windows");
      await connector.setScheduledTaskEnabled(server, credentials, String(params.taskName), String(params.taskPath), value === true);
      return;
    }
    if (operationId === "linux.sysctl.set") {
      if (typeof connector.setSysctlValue !== "function") throw new ConnectorError("El conector no admite sysctl");
      await connector.setSysctlValue(server, credentials, String(params.key), String(value));
      return;
    }
    if (operationId === "linux.systemd.unit.set_enabled") {
      if (typeof connector.setSystemdUnitEnabled !== "function") throw new ConnectorError("El conector no admite systemd");
      await connector.setSystemdUnitEnabled(server, credentials, String(params.unitName), value === true);
      return;
    }
    if (operationId === "linux.systemd.unit.set_active") {
      if (typeof connector.setSystemdUnitActive !== "function") throw new ConnectorError("El conector no admite systemd");
      const action = revert ? (value === true ? "start" : "stop") : String(params.action);
      if (action !== "start" && action !== "stop" && action !== "restart" && action !== "reload") throw new ConnectorError("Acción systemd no válida");
      await connector.setSystemdUnitActive(server, credentials, String(params.unitName), action);
      return;
    }
    throw new ConnectorError("Operación no soportada");
  }

  async requestOperation(user: User, input: { operationId: string; serverId: string; params?: Record<string, unknown>; justification: string; ticket: string; breakGlass?: boolean }): Promise<OperationRequest> {
    this.require(user, "actions:request");
    const definition = getOperationDefinition(input.operationId);
    if (!definition) throw new ValidationError("Operación no permitida");
    const server = await this.authorizedServer(user, input.serverId, "actions:request");
    if (server.os !== definition.os || server.connector !== definition.connector) {
      throw new ValidationError("La operación no aplica al servidor seleccionado");
    }
    const parsed = definition.schema.safeParse(input.params ?? {});
    if (!parsed.success) throw new ValidationError(parsed.error.issues[0]?.message ?? "Parámetros de operación no válidos");
    const params = parsed.data as Record<string, unknown>;
    if (definition.id === "windows.update.install" && Array.isArray(params.kbArticleIds)) {
      params.kbArticleIds = params.kbArticleIds.map((value) => String(value).toUpperCase());
    }
    const justification = typeof input.justification === "string" ? input.justification.trim() : "";
    if (!justification) throw new ValidationError("La justificación es obligatoria");
    if (justification.length > 500) throw new ValidationError("La justificación no puede superar 500 caracteres");
    const ticket = typeof input.ticket === "string" ? input.ticket.trim() : "";
    if (!ticket) throw new ValidationError("El ticket es obligatorio");
    if (ticket.length > 100) throw new ValidationError("El ticket no puede superar 100 caracteres");
    if (!/^[A-Za-z0-9_.\/-]+$/.test(ticket)) throw new ValidationError("El ticket contiene caracteres no permitidos");
    const breakGlass = input.breakGlass === true;
    if (breakGlass && user.role !== "root") throw new AccessError("Solo el rol Root puede usar break-glass");
    await this.ensureOperationAllowed(server.id, new Date(), breakGlass);
    const connector = this.operationConnector(server, definition.id);
    const credentials = this.credentials(server.credentialCiphertext);
    const timeoutMs = Math.min(definition.timeoutMs, config.operationTimeoutMs);
    let state: { value: string | boolean; target: string; snapshot?: unknown };
    try {
      state = await withTimeout(
        this.readOperationState(connector, server, credentials, definition.id, params),
        timeoutMs,
        "Tiempo de preparación de la operación agotado",
      );
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      console.error(`Fallo al preparar operación (${definition.id}) con ${server.host}: ${detail.slice(0, 400)}`);
      throw new ConnectorError("No se pudo preparar la operación en el servidor");
    }
    if (definition.id === "windows.firewall.rule.create" && state.value === "present") {
      throw new ValidationError("Ya existe una regla de firewall con ese nombre");
    }
    if (definition.id === "windows.firewall.rule.delete" && state.value !== "present") {
      throw new ValidationError("La regla de firewall no existe");
    }
    if (definition.id === "windows.firewall.rule.update" && state.value === "absent") {
      throw new ValidationError("La regla de firewall no existe");
    }
    if (definition.id === "windows.scheduled_task.run" && state.value !== "available") {
      throw new ValidationError("La tarea programada no está habilitada");
    }
    if (definition.id === "windows.scheduled_task.create" && state.value === "present") {
      throw new ValidationError("La tarea programada ya existe");
    }
    if ((definition.id === "windows.scheduled_task.update" || definition.id === "windows.scheduled_task.delete") && state.value !== "present") {
      throw new ValidationError("La tarea programada no existe");
    }
    if (definition.id === "windows.update.install" && state.value !== "pending") {
      throw new ValidationError("Todas las actualizaciones indicadas deben estar pendientes antes de instalar");
    }
    if (definition.id === "windows.process.terminate") {
      const snapshot = state.snapshot as { name?: string } | undefined;
      const actualName = String(snapshot?.name ?? "");
      if (state.value !== "present" || !actualName) throw new ValidationError("El proceso no existe");
      if (actualName.toLowerCase() !== String(params.processName).toLowerCase()) throw new ValidationError("El PID no corresponde al proceso indicado");
      if (isProtectedWindowsProcess(actualName)) throw new ValidationError("No se puede terminar un proceso crítico del sistema.");
    }
    if (definition.id === "windows.iis.app_pool.recycle" && state.value !== "started") {
      throw new ValidationError("El pool IIS debe estar iniciado para reciclarse");
    }
    this.assertSafeFirewallContext(definition.id, params, state, server.port);
    const requestedValue = this.operationRequestedValue(definition.id, params, state.value);
    const summary = (definition.summarize as (value: Record<string, unknown>) => string)(params);
    const plan = {
      operationId: definition.id,
      version: definition.version,
      summary,
      target: state.target,
      before: state.value,
      requested: requestedValue,
      ...(state.snapshot !== undefined ? { snapshot: state.snapshot } : {}),
    };
    const pending = await this.repository.createOperation({
      operationId: definition.id,
      serverId: server.id,
      params,
      plan,
      requestedBy: user,
      justification,
      ticket,
      breakGlass,
    });
    await this.repository.addAudit(user.id, "operation.requested", "operation", pending.id, {
      operationId: definition.id,
      serverId: server.id,
      risk: definition.risk,
      target: state.target,
      ticket,
      breakGlass,
    });
    if (breakGlass) {
      await this.repository.addAudit(user.id, "operation.break_glass.used", "operation", pending.id, {
        operationId: definition.id,
        serverId: server.id,
        ticket,
      });
    }
    return pending;
  }

  async approveOperation(user: User, id: string): Promise<OperationRequest> {
    this.require(user, "actions:approve");
    const current = await this.repository.getOperation(id, { allowedServerIds: user.allowedServerIds });
    if (!current || current.status !== "pending") throw new MissingEntityError("Solicitud pendiente no encontrada");
    if (current.requestedBy === user.id) throw new AccessError("La persona que solicitó el cambio no puede aprobarlo");
    await this.ensureOperationAllowed(current.serverId, new Date(), current.breakGlass);
    const definition = getOperationDefinition(current.operationId);
    const decided = await this.repository.decideOperation(
      id,
      { id: user.id, allowedServerIds: user.allowedServerIds },
      "approved",
      { maxAttempts: definition?.maxAttempts ?? 1 },
    );
    if (!decided) throw new MissingEntityError("La solicitud ya fue revisada");
    await this.repository.addAudit(user.id, "operation.approved", "operation", id, {
      operationId: decided.operationId,
      serverId: decided.serverId,
      maxAttempts: decided.maxAttempts,
    });
    return decided;
  }

  async cancelOperation(user: User, id: string): Promise<OperationRequest> {
    this.require(user, "servers:read");
    const canReviewAny = can(user, "actions:approve");
    const current = await this.repository.getOperation(id, {
      allowedServerIds: user.allowedServerIds,
      ...(canReviewAny ? {} : { requestedBy: user.id }),
    });
    if (!current) throw new MissingEntityError("Solicitud de operación no encontrada");
    if (current.status !== "pending" && current.status !== "queued") throw new ValidationError("Solo se puede cancelar una solicitud pendiente o en cola");
    const cancelled = await this.repository.cancelOperation(
      id,
      { id: user.id, allowedServerIds: user.allowedServerIds },
      canReviewAny && current.requestedBy !== user.id,
    );
    if (!cancelled) throw new MissingEntityError("La solicitud ya fue revisada");
    await this.repository.addAudit(user.id, "operation.cancelled", "operation", id, {
      operationId: current.operationId,
      serverId: current.serverId,
      requestedBy: current.requestedBy,
    });
    return cancelled;
  }

  async retryOperation(user: User, id: string): Promise<OperationRequest> {
    this.require(user, "actions:request");
    const canReviewAny = can(user, "actions:approve");
    const original = await this.repository.getOperation(id, {
      allowedServerIds: user.allowedServerIds,
      ...(canReviewAny ? {} : { requestedBy: user.id }),
    });
    if (!original) throw new MissingEntityError("Solicitud de operación no encontrada");
    if (original.status !== "failed") throw new ValidationError("Solo se pueden reintentar operaciones fallidas");
    if (!original.justification || !original.ticket) {
      throw new ValidationError("La solicitud original no tiene justificación y ticket completos; crea una nueva solicitud");
    }
    let params: Record<string, unknown>;
    try {
      params = JSON.parse(original.paramsJson) as Record<string, unknown>;
    } catch {
      throw new ValidationError("La solicitud original no tiene parámetros válidos");
    }
    const created = await this.requestOperation(user, {
      operationId: original.operationId,
      serverId: original.serverId,
      params,
      justification: original.justification,
      ticket: original.ticket,
      breakGlass: original.breakGlass,
    });
    await this.repository.addAudit(user.id, "operation.retry.requested", "operation", created.id, {
      operationId: created.operationId,
      serverId: created.serverId,
      retryOf: original.id,
    });
    return created;
  }

  async rejectOperation(user: User, id: string): Promise<OperationRequest> {
    this.require(user, "actions:approve");
    const current = await this.repository.getOperation(id, { allowedServerIds: user.allowedServerIds });
    if (!current || current.status !== "pending") throw new MissingEntityError("Solicitud pendiente no encontrada");
    if (current.requestedBy === user.id) throw new AccessError("La persona que solicitó el cambio no puede aprobarlo");
    const decided = await this.repository.decideOperation(id, { id: user.id, allowedServerIds: user.allowedServerIds }, "rejected");
    if (!decided) throw new MissingEntityError("La solicitud ya fue revisada");
    await this.repository.addAudit(user.id, "operation.rejected", "operation", id, {
      operationId: current.operationId,
      serverId: current.serverId,
    });
    return decided;
  }

  async processNextQueuedOperation(workerId: string, now = new Date()): Promise<boolean> {
    if (now.getTime() - this.lastStaleRecoveryAt >= Math.min(config.operationLeaseTimeoutMs, 5_000)) {
      this.lastStaleRecoveryAt = now.getTime();
      const cutoff = new Date(now.getTime() - config.operationLeaseTimeoutMs);
      const recovered = await this.repository.recoverStaleOperations(now, cutoff);
      for (const operation of recovered) {
        await this.repository.addAudit(operation.approvedBy ?? null, operation.status === "failed" ? "operation.failed" : "operation.retry.scheduled", "operation", operation.id, {
          operationId: operation.operationId,
          serverId: operation.serverId,
          attempts: operation.attempts,
          reason: "lease_expired",
          ...(operation.status === "failed" ? { rollback: "unknown" } : {}),
        });
      }
    }
    const operation = await this.repository.claimOperation(workerId, now);
    if (!operation) return false;
    const heartbeatMs = Math.max(1_000, Math.floor(config.operationLeaseTimeoutMs / 3));
    const heartbeat = setInterval(() => {
      if (typeof this.repository.extendOperationLease !== "function") return;
      void this.repository.extendOperationLease(operation.id, workerId, new Date()).catch(() => false);
    }, heartbeatMs);
    heartbeat.unref?.();
    let outcome: OperationExecutionOutcome;
    try {
      outcome = await this.executeClaimedOperation(operation);
    } catch (error) {
      clearInterval(heartbeat);
      const detail = error instanceof Error ? error.message : String(error);
      console.error(`Fallo inesperado en operación (${operation.operationId}) [${operation.id.slice(0, 8)}]: ${detail.slice(0, 300)}`);
      const errorSummary = "Fallo inesperado del worker";
      if (operation.attempts < operation.maxAttempts) {
        const nextAttemptAt = new Date(now.getTime() + config.operationRetryBackoffMs);
        const requeued = await this.repository.requeueOperation(operation.id, workerId, nextAttemptAt, errorSummary);
        if (requeued) {
          await this.repository.addAudit(operation.approvedBy ?? null, "operation.retry.scheduled", "operation", operation.id, {
            operationId: operation.operationId,
            serverId: operation.serverId,
            attempts: operation.attempts,
            maxAttempts: operation.maxAttempts,
            nextAttemptAt: nextAttemptAt.toISOString(),
            reason: "worker_error",
          });
        }
        return requeued;
      }
      const finished = await this.repository.finishOperation(operation.id, workerId, "failed", JSON.stringify({ operationId: operation.operationId, error: errorSummary }), errorSummary);
      if (finished) {
        await this.repository.addAudit(operation.approvedBy ?? null, "operation.failed", "operation", operation.id, {
          operationId: operation.operationId,
          serverId: operation.serverId,
          rollback: "not_attempted",
        });
      }
      return finished;
    }
    clearInterval(heartbeat);
    if (outcome.status === "succeeded") {
      const finished = await this.repository.finishOperation(operation.id, workerId, "succeeded", outcome.result, null);
      if (finished) {
        await this.repository.addAudit(operation.approvedBy ?? null, "operation.succeeded", "operation", operation.id, outcome.audit);
      }
      return finished;
    }
    if (outcome.retryable && operation.attempts < operation.maxAttempts) {
      const delay = Math.min(config.operationRetryBackoffMs * 2 ** Math.max(0, operation.attempts - 1), config.operationMaxRetryBackoffMs);
      const nextAttemptAt = new Date(now.getTime() + delay);
      const requeued = await this.repository.requeueOperation(operation.id, workerId, nextAttemptAt, outcome.errorSummary);
      if (requeued) {
        await this.repository.addAudit(operation.approvedBy ?? null, "operation.retry.scheduled", "operation", operation.id, {
          operationId: operation.operationId,
          serverId: operation.serverId,
          attempts: operation.attempts,
          maxAttempts: operation.maxAttempts,
          nextAttemptAt: nextAttemptAt.toISOString(),
        });
      }
      return requeued;
    }
    const finished = await this.repository.finishOperation(operation.id, workerId, "failed", outcome.result, outcome.errorSummary);
    if (finished) {
      await this.repository.addAudit(operation.approvedBy ?? null, "operation.failed", "operation", operation.id, outcome.audit);
    }
    return finished;
  }

  private async executeClaimedOperation(operation: OperationRequest): Promise<OperationExecutionOutcome> {
    const failed = (message: string, audit: OperationAuditDetails, retryable = false, errorSummary = message): OperationExecutionOutcome => ({
      status: "failed",
      result: JSON.stringify({ error: message }),
      audit,
      retryable,
      errorSummary,
    });
    const baseAudit: OperationAuditDetails = { operationId: operation.operationId, serverId: operation.serverId, rollback: "not_attempted" };
    const definition = getOperationDefinition(operation.operationId);
    if (!definition) return failed("Operación no soportada", baseAudit);
    const server = await this.repository.getServer(operation.serverId);
    if (!server) return failed("Servidor no encontrado", baseAudit);
    let connector: ServerOperationConnector;
    let credentials: ServerCredentials;
    try {
      connector = this.operationConnector(server, definition.id);
      credentials = this.credentials(server.credentialCiphertext);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      console.error(`Fallo al preparar ejecución de operación (${definition.id}) con ${server.host}: ${detail.slice(0, 400)}`);
      return failed("No se pudo preparar la ejecución", baseAudit, false, "No se pudo preparar la ejecución");
    }
    let rawParams: unknown;
    try {
      rawParams = JSON.parse(operation.paramsJson) as unknown;
    } catch {
      return failed("Parámetros inválidos", baseAudit);
    }
    const parsed = definition.schema.safeParse(rawParams);
    if (!parsed.success) return failed("Parámetros inválidos", baseAudit);
    const params = parsed.data as Record<string, unknown>;
    let requestedValue = definition.id === "windows.firewall.rule.update"
      ? ("" as string | boolean)
      : this.operationRequestedValue(definition.id, params);
    const timeoutMs = Math.min(definition.timeoutMs, config.operationTimeoutMs);
    let previousValue: string | boolean | undefined;
    let previousSnapshot: unknown;
    let target = "";
    let rollback: "not_needed" | "not_supported" | "succeeded" | "failed" = "not_needed";
    try {
      const before = await withTimeout(
        this.readOperationState(connector, server, credentials, definition.id, params),
        timeoutMs,
        "Tiempo de lectura del estado inicial agotado",
      );
      this.assertSafeFirewallContext(definition.id, params, before, server.port);
      if (definition.id === "windows.process.terminate") {
        const snapshot = before.snapshot as { name?: string } | undefined;
        const actualName = String(snapshot?.name ?? "");
        if (before.value !== "present" || actualName.toLowerCase() !== String(params.processName).toLowerCase()) throw new Error("El proceso cambió antes de terminar");
        if (isProtectedWindowsProcess(actualName)) throw new Error("No se puede terminar un proceso crítico del sistema");
      }
      if (definition.id === "windows.scheduled_task.create" && before.value !== "absent") throw new Error("La tarea programada ya existe");
      if ((definition.id === "windows.scheduled_task.update" || definition.id === "windows.scheduled_task.delete") && before.value !== "present") throw new Error("La tarea programada ya no existe");
      if (definition.id === "windows.update.install" && before.value !== "pending") throw new Error("Las actualizaciones ya no están pendientes");
      if (definition.id === "windows.firewall.rule.update") requestedValue = this.operationRequestedValue(definition.id, params, before.value);
      previousValue = before.value;
      previousSnapshot = before.snapshot;
      target = before.target;
      await withTimeout(
        this.applyOperationState(connector, server, credentials, definition.id, params, requestedValue),
        timeoutMs,
        "Tiempo de ejecución de la operación agotado",
      );
      const after = await withTimeout(
        this.readOperationState(connector, server, credentials, definition.id, params),
        timeoutMs,
        "Tiempo de verificación de la operación agotado",
      );
      target = after.target;
      if (after.value !== requestedValue) throw new Error("La verificación posterior no coincide con el estado solicitado");
      const result = {
        operationId: definition.id,
        target,
        before: previousValue,
        requested: requestedValue,
        observed: after.value,
        verified: true,
        ...(typeof after.value === "boolean" ? { enabled: after.value } : {}),
        ...(definition.id === "windows.update.install" && after.snapshot && typeof after.snapshot === "object" && "updates" in after.snapshot
          ? { updates: (after.snapshot as { updates?: unknown }).updates }
          : {}),
      };
      return {
        status: "succeeded",
        result: JSON.stringify(result),
        audit: { operationId: definition.id, serverId: operation.serverId, target, verified: true },
      };
    } catch (error) {
      if (previousValue !== undefined) {
        if (operationSupportsRollback(definition.id)) {
          try {
            await withTimeout(
              this.applyOperationState(connector, server, credentials, definition.id, params, previousValue, true, previousSnapshot),
              timeoutMs,
              "Tiempo de rollback de la operación agotado",
            );
            rollback = "succeeded";
          } catch {
            rollback = "failed";
          }
        } else {
          rollback = "not_supported";
        }
      }
      const detail = error instanceof Error ? error.message : String(error);
      console.error(`Fallo al ejecutar operación (${definition.id}) con ${server.host}: ${detail.slice(0, 400)}`);
      return {
        status: "failed",
        result: JSON.stringify({
          operationId: definition.id,
          target,
          before: previousValue ?? null,
          requested: requestedValue,
          error: "No se pudo completar la operación",
          rollback,
        }),
        audit: {
          operationId: definition.id,
          serverId: operation.serverId,
          target: target || null,
          rollback,
        },
        retryable: false,
        errorSummary: `No se pudo completar la operación (rollback: ${rollback})`,
      };
    }
  }

  async overview(user: User) {
    const servers = can(user, "servers:read") ? await this.repository.listServers({ allowedServerIds: user.allowedServerIds }) : null;
    const actions = await this.repository.listActions(this.actionFilter(user));
    return {
      generatedAt: new Date().toISOString(),
      servers,
      actions,
      counts: {
        servers: servers?.length ?? null,
        actions: actions.length,
        pendingActions: actions.filter((action) => action.status === "pending").length,
      },
    };
  }

  async listSystemUsers(user: User, serverId: string): Promise<SystemAccounts> {
    return this.runDiagnosticOperation(user, serverId, "system.users", {}, (connector, server, credentials) => connector.systemUsers(server, credentials));
  }

  async networkInfo(user: User, serverId: string): Promise<NetworkInfo> {
    return this.runDiagnosticOperation(user, serverId, "network.info", {}, (connector, server, credentials) => connector.networkInfo(server, credentials));
  }

  async networkProbe(user: User, serverId: string, input: { mode: string; target: string; port?: number }): Promise<NetworkProbeResult> {
    let query: ReturnType<typeof validateNetworkProbe>;
    try {
      query = validateNetworkProbe(input);
    } catch (error) {
      throw new ValidationError(error instanceof Error ? error.message : "Parámetros de diagnóstico de red no válidos");
    }
    return this.runDiagnosticOperation(
      user,
      serverId,
      `network.probe.${query.mode}`,
      { mode: query.mode, target: query.target, port: query.port },
      (connector, server, credentials) => connector.networkProbe(server, credentials, {
        mode: query.mode,
        target: query.target,
        ...(query.port !== null ? { port: query.port } : {}),
      }),
    );
  }

  async listServerFiles(user: User, serverId: string, correlationId?: string): Promise<RemoteFileSummary[]> {
    const auditDetails: Record<string, string | number | boolean | null> = {};
    return this.runAdminOperation(user, serverId, "files.list", "servers:read", false, auditDetails, async (connector, server, credentials) => {
      if (!connector.listFiles) throw new ConnectorError("La transferencia de archivos no está disponible");
      const files = await connector.listFiles(server, credentials);
      const bounded = files.slice(0, 100);
      auditDetails.count = bounded.length;
      return bounded;
    }, correlationId);
  }

  async downloadServerFile(user: User, serverId: string, fileName: string, correlationId?: string): Promise<{ fileName: string; size: number; content: Buffer }> {
    const auditDetails: Record<string, string | number | boolean | null> = {
      fileName: allowedReadFileName.test(fileName) ? fileName : "rejected",
    };
    return this.runAdminOperation(user, serverId, "files.download", "servers:read", false, auditDetails, async (connector, server, credentials) => {
      assertReadFileName(fileName);
      if (!connector.downloadFile) throw new ConnectorError("La descarga no está disponible");
      const content = await connector.downloadFile(server, credentials, fileName);
      if (content.byteLength > MAX_FILE_BYTES) throw new ValidationError("El archivo supera el límite de 1 MiB");
      auditDetails.bytes = content.byteLength;
      return { fileName, size: content.byteLength, content };
    }, correlationId);
  }

  async writeServerFile(user: User, serverId: string, fileName: string, content: string, correlationId?: string): Promise<{ fileName: string; bytesWritten: number }> {
    const auditDetails: Record<string, string | number | boolean | null> = {
      fileName: fileName === "index.html" ? fileName : "rejected",
    };
    return this.runAdminOperation(user, serverId, "files.write", "servers:write", false, auditDetails, async (connector, server, credentials) => {
      if (fileName !== "index.html") throw new ValidationError("Solo se permite escribir index.html");
      const bytes = encodeUtf8(content);
      if (!connector.writeIndexFile) throw new ConnectorError("La escritura de archivos no está disponible");
      await connector.writeIndexFile(server, credentials, bytes);
      auditDetails.bytes = bytes.byteLength;
      return { fileName, bytesWritten: bytes.byteLength };
    }, correlationId);
  }

  async deployServerFile(user: User, serverId: string, content: string, correlationId?: string): Promise<{ fileName: "index.html"; bytesWritten: number; deployed: true }> {
    const auditDetails: Record<string, string | number | boolean | null> = { fileName: "index.html" };
    return this.runAdminOperation(user, serverId, "files.deploy", "servers:write", false, auditDetails, async (connector, server, credentials) => {
      const bytes = encodeUtf8(content);
      if (!/<!doctype\s+html/i.test(content) || !/<html(?:\s|>)/i.test(content) || !/<\/html\s*>/i.test(content)) {
        throw new ValidationError("El despliegue requiere un documento HTML completo");
      }
      if (!connector.writeIndexFile) throw new ConnectorError("La publicación no está disponible");
      await connector.writeIndexFile(server, credentials, bytes);
      auditDetails.bytes = bytes.byteLength;
      return { fileName: "index.html", bytesWritten: bytes.byteLength, deployed: true };
    }, correlationId);
  }

  async runAdminCommand(user: User, serverId: string, command: string, correlationId?: string): Promise<{ command: AdminCommandId; output: string }> {
    const commandId = adminCommandIds.includes(command as AdminCommandId) ? command : "rejected";
    return this.runAdminOperation(user, serverId, "command.execute", "servers:exec", true, {
      command: commandId,
    }, async (connector, server, credentials) => {
      if (!adminCommandIds.includes(command as AdminCommandId)) throw new ValidationError("La operación administrativa no está permitida");
      if (!can(user, "servers:exec")) throw new AccessError("No tienes permiso para esta operación");
      if (!connector.runAdminCommand) throw new ConnectorError("La ejecución administrativa no está disponible");
      const output = await connector.runAdminCommand(server, credentials, command as AdminCommandId);
      return { command: command as AdminCommandId, output: output.slice(0, 64 * 1024) };
    }, correlationId);
  }

  async requestServiceAction(user: User, serverId: string, serviceName: string, action: ServiceAction, auditEventType = "action.requested") {
    await this.authorizedServer(user, serverId, "actions:request");
    if (!/^[a-zA-Z0-9_.@:-]{1,128}$/.test(serviceName)) throw new ValidationError("El nombre del servicio no es válido");
    if (!["start", "stop", "restart"].includes(action)) throw new ValidationError("La acción no está permitida");
    const pending = await this.repository.createAction({ serverId, serviceName, action, requestedBy: user });
    await this.repository.addAudit(user.id, auditEventType, "action", pending.id, { serverId, serviceName, action });
    return pending;
  }

  async approveAction(user: User, actionId: string) {
    this.require(user, "actions:approve");
    const action = await this.repository.getAction(actionId, this.actionFilter(user));
    if (!action || action.status !== "pending") throw new MissingEntityError("Solicitud pendiente no encontrada");
    if (!canApproveOwnAction(user, action.requestedBy)) throw new AccessError("La persona que solicitó el cambio no puede aprobarlo");
    const decided = await this.repository.decideAction(actionId, this.actionActor(user), "approved");
    if (!decided) throw new MissingEntityError("La solicitud ya fue revisada");
    await this.executeApprovedAction(decided);
    const result = await this.repository.getAction(actionId, this.actionFilter(user));
    await this.repository.addAudit(user.id, "action.approved", "action", actionId, { status: result?.status ?? null });
    return result;
  }

  private async executeApprovedAction(action: ActionRequest): Promise<void> {
    try {
      const server = await this.repository.getServer(action.serverId);
      if (!server) throw new MissingEntityError("Servidor no encontrado");
      const credentials = JSON.parse(decryptSecret(server.credentialCiphertext));
      const result = await this.connectors[server.connector].changeService(server, credentials, action.serviceName, action.action);
      await this.repository.finishAction(action.id, "succeeded", result.slice(0, 2000));
    } catch {
      await this.repository.finishAction(action.id, "failed", "No se pudo ejecutar la acción. Revisa la conectividad y los permisos de la cuenta remota.");
    }
  }

  async rejectAction(user: User, actionId: string) {
    this.require(user, "actions:approve");
    const action = await this.repository.getAction(actionId, this.actionFilter(user));
    if (!action || action.status !== "pending") throw new MissingEntityError("Solicitud pendiente no encontrada");
    if (!canApproveOwnAction(user, action.requestedBy)) throw new AccessError("La persona que solicitó el cambio no puede aprobarlo");
    const rejected = await this.repository.decideAction(actionId, this.actionActor(user), "rejected");
    if (!rejected) throw new MissingEntityError("La solicitud ya fue revisada");
    await this.repository.addAudit(user.id, "action.rejected", "action", actionId);
    return rejected;
  }
}
