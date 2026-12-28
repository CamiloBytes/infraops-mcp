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
  type ScheduledTaskInfo,
  type ServerConnector,
  type SharedFolderInfo,
  type SystemAccounts,
  type SystemInfo,
  type TerminalHandle,
  type TimeSyncStatus,
  type WindowsCertificatesInventory,
  type WindowsDetails,
  type WindowsDiskQuotasInventory,
  type WindowsEventLogExport,
  type WindowsDisksInventory,
  type WindowsFeaturesInventory,
  type WindowsFirewallPolicy,
  type WindowsHotfixesInventory,
  type WindowsLocalUsersInventory,
  type WindowsNetworkProfilesInventory,
  type WindowsSessionsInventory,
  type WindowsUpdateCompliance,
  type WindowsVolumesInventory,
  type WindowsVssInventory,
} from "../interfaces/server-connector.js";
import type { AuditFilter, InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import { connectorSupports } from "../interfaces/server-connector.js";
import type { ActionRequest, FileChangeOperation, FileChangeRequest, ConnectionCheck, OperationRequest, OperationWindow, PublicServer, ServerCredentials, ServerRecord, ServerRegistrationInput, ServiceAction, User } from "../types/domain.js";
import { decryptSecret, encryptSecret } from "../crypto.js";
import { config } from "../config.js";
import { verifyAuditChain as verifyAuditChainEntries, type AuditVerification } from "../audit-integrity.js";
import {
  getOperationDefinition,
  OperationPreconditionError,
  operationCatalog,
  operationCatalogIntegrity,
  parseControlledOperationParams,
  type OperationDefinition,
  type OperationState,
  type OperationStateValue,
} from "../operations/catalog.js";
import { validateNetworkProbe } from "../network-probe.js";
import { DEFAULT_OPERATION_MAX_OUTPUT_BYTES } from "../operations/controlled-operation.js";
import { serializeOperationResult } from "../operations/result.js";
import { OperationQueue, type OperationAuditDetails, type OperationExecutionOutcome } from "../operations/queue.js";
import { protectOperationParams, redactOperationParamsJson, revealOperationParams } from "../operations/secret-params.js";
import { operationMetadata, operationRequiredApprovals, operationWarnings } from "../operations/catalog-metadata.js";
import { sendWebhookNotifications, validWebhookUrls } from "../notifications.js";
import { runbookCatalog, runbookCatalogIntegrity } from "../operations/runbooks.js";
import { adminInvocationPolicy, approvedPowerShellInvocationPolicy, ConnectorInvocation, connectorInvocationPresets, filesInvocationPolicy } from "./connector-invocation.js";
import {
  APPROVED_POWERSHELL_SCRIPTS,
  approvedPowerShellCatalogIntegrity,
  approvedPowerShellScriptMetadata,
  getApprovedPowerShellScript,
  parseApprovedPowerShellParams,
} from "../approved-powershell.js";
import { AccessError, ConnectorError, MissingEntityError, ValidationError } from "./errors.js";
import {
  auditSearchSchema,
  diagnosticLogSchema,
  diagnosticPortSchema,
  diagnosticProcessSchema,
  fileChangeSchema,
  fileDirectorySchema,
  fileSearchSchema,
  inventoryLimitSchema,
  operationPreviewSchema,
  operationRequestSchema,
  operationWindowInputSchema,
  packageQuerySchema,
  pathInputSchema,
  searchLogsSchema,
  serviceActionSchema,
  serviceNameSchema,
  webPageCreateSchema,
  iisWebPageCreateSchema,
  windowsEventExportSchema,
  rebootVerificationSchema,
  approvedPowerShellRunSchema,
} from "../validation/inputs.js";
import { can, canAccessServer, canApproveOwnAction } from "./authorization-service.js";

export { AccessError, ConnectorError, MissingEntityError, ValidationError } from "./errors.js";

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
  destination?: string;
  content?: string;
  overwrite?: boolean;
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

const DEFAULT_FILE_ROOTS: Record<"linux" | "windows", string[]> = {
  linux: ["/var/www", "/srv", "/opt", "/etc/nginx"],
  windows: ["C:\\inetpub", "C:\\Shares"],
};
const sensitiveFileName = /^(?:\.env(?:\..+)?|id_(?:rsa|dsa|ecdsa|ed25519)|\.pgpass|\.netrc|.+\.(?:pem|key|p12|pfx|kdbx|jks|keystore))$/i;

function fileChangePermission(operation: FileChangeOperation): string {
  return operation === "create_folder" || operation === "write_text_file" || operation === "copy_path" || operation === "move_path" || operation === "delete_path"
    ? "servers:files:write"
    : "servers:shares:manage";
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
  const hasTransferFields = parsed.destination !== undefined || parsed.content !== undefined || parsed.overwrite !== undefined;
  if (operation === "create_folder") {
    if (parsed.shareName !== undefined || parsed.owner !== undefined || parsed.group !== undefined || parsed.mode !== undefined
      || parsed.principal !== undefined || parsed.access !== undefined || parsed.acl !== undefined || parsed.recursive !== undefined || hasTransferFields) {
      throw new ValidationError("create_folder solo acepta path");
    }
    return { root: resolved.root, path: resolved.path };
  }
  if (operation === "write_text_file") {
    if (parsed.shareName !== undefined || parsed.owner !== undefined || parsed.group !== undefined || parsed.mode !== undefined
      || parsed.principal !== undefined || parsed.access !== undefined || parsed.acl !== undefined || parsed.recursive !== undefined || parsed.destination !== undefined) {
      throw new ValidationError("write_text_file solo acepta path, content y overwrite");
    }
    if (parsed.content === undefined) throw new ValidationError("Indica el contenido de texto a escribir");
    return {
      root: resolved.root,
      path: resolved.path,
      content: parsed.content,
      overwrite: parsed.overwrite === true,
    };
  }
  if (operation === "copy_path" || operation === "move_path") {
    if (parsed.shareName !== undefined || parsed.owner !== undefined || parsed.group !== undefined || parsed.mode !== undefined
      || parsed.principal !== undefined || parsed.access !== undefined || parsed.acl !== undefined || parsed.recursive !== undefined || parsed.content !== undefined) {
      throw new ValidationError(`${operation} solo acepta path, destination y overwrite`);
    }
    if (parsed.destination === undefined) throw new ValidationError("Indica la ruta de destino");
    const destination = normalizeRemotePath(server.os, parsed.destination);
    const separator = server.os === "windows" ? "\\" : "/";
    const rootComparable = server.os === "windows" ? resolved.root.toLowerCase() : resolved.root;
    const pathComparable = server.os === "windows" ? resolved.path.toLowerCase() : resolved.path;
    const destinationComparable = server.os === "windows" ? destination.toLowerCase() : destination;
    if (destinationComparable === rootComparable || !destinationComparable.startsWith(`${rootComparable}${separator}`)) {
      throw new ValidationError("El destino debe estar dentro de la misma raíz permitida");
    }
    if (destinationComparable === pathComparable) throw new ValidationError("El origen y el destino no pueden ser iguales");
    return {
      root: resolved.root,
      path: resolved.path,
      destination,
      overwrite: parsed.overwrite === true,
    };
  }
  if (operation === "delete_path") {
    if (parsed.shareName !== undefined || parsed.owner !== undefined || parsed.group !== undefined || parsed.mode !== undefined
      || parsed.principal !== undefined || parsed.access !== undefined || parsed.acl !== undefined || hasTransferFields) {
      throw new ValidationError("delete_path solo acepta path y recursive");
    }
    return { root: resolved.root, path: resolved.path, recursive: parsed.recursive === true };
  }
  if (operation === "create_shared_folder") {
    if (hasTransferFields) throw new ValidationError("La carpeta compartida no acepta destination, content ni overwrite");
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
  if (hasTransferFields) throw new ValidationError("El cambio de permisos no acepta destination, content ni overwrite");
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

function isCompleteHtmlDocument(content: string): boolean {
  return /<!doctype\s+html/i.test(content) && /<html(?:\s|>)/i.test(content) && /<\/html\s*>/i.test(content);
}

function normalizeIisPath(value: string): string {
  const trimmed = value.trim();
  if (trimmed === "/" || trimmed === "") return "/";
  const withLeading = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  const withoutTrailing = withLeading.replace(/\/+$/, "");
  return withoutTrailing || "/";
}

function joinWindowsSubfolder(base: string, subfolder?: string): string {
  const cleaned = (subfolder ?? "").trim().replace(/^[\\/]+|[\\/]+$/g, "");
  if (!cleaned) return base;
  return `${base.replace(/\\+$/, "")}\\${cleaned.replace(/\//g, "\\")}`;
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
  private readonly operationQueue: OperationQueue;
  private readonly connectorInvocation: ConnectorInvocation;

  constructor(
    private readonly repository: InfrastructureRepository,
    private readonly connectors: ConnectorRegistry,
  ) {
    this.operationQueue = new OperationQueue(
      this.repository,
      (actorId, eventType, operationId, details) =>
        this.repository.addAudit(actorId, eventType, "operation", operationId, details),
      {
        leaseTimeoutMs: config.operationLeaseTimeoutMs,
        retryBackoffMs: config.operationRetryBackoffMs,
        maxRetryBackoffMs: config.operationMaxRetryBackoffMs,
      },
    );
    this.connectorInvocation = new ConnectorInvocation(this.repository, this.connectors);
  }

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
      const files = await this.connectorInvocation.resolve(user, request.serverId, {
        permission,
        capability: "files",
        capabilityMessage: "El conector no admite operaciones de archivos",
      });
      server = files.server;
      const stored = JSON.parse(request.paramsJson) as Record<string, unknown>;
      delete stored.root;
      const params = validateFileChangeInput(server, operation, stored);
      pathForAudit = String(params.path ?? "").slice(0, 500);
      let result: FileOperationResult;
      if (operation === "create_folder") {
        result = await files.connector.createFolder(server, files.credentials, { root: String(params.root), path: String(params.path) });
      } else if (operation === "write_text_file") {
        if (typeof files.connector.writeTextFile !== "function") throw new ConnectorError("La escritura de archivos de texto no está disponible");
        result = await files.connector.writeTextFile(server, files.credentials, {
          root: String(params.root),
          path: String(params.path),
          content: String(params.content),
          overwrite: params.overwrite === true,
        });
      } else if (operation === "copy_path") {
        if (typeof files.connector.copyPath !== "function") throw new ConnectorError("La copia de archivos no está disponible");
        result = await files.connector.copyPath(server, files.credentials, {
          root: String(params.root),
          path: String(params.path),
          destination: String(params.destination),
          overwrite: params.overwrite === true,
        });
      } else if (operation === "move_path") {
        if (typeof files.connector.movePath !== "function") throw new ConnectorError("El movimiento de archivos no está disponible");
        result = await files.connector.movePath(server, files.credentials, {
          root: String(params.root),
          path: String(params.path),
          destination: String(params.destination),
          overwrite: params.overwrite === true,
        });
      } else if (operation === "delete_path") {
        if (typeof files.connector.deletePath !== "function") throw new ConnectorError("La eliminación de archivos no está disponible");
        result = await files.connector.deletePath(server, files.credentials, {
          root: String(params.root),
          path: String(params.path),
          recursive: params.recursive === true,
        });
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

  async listWebRoots(user: User, serverId: string) {
    this.require(user, "servers:files:read");
    const server = await this.authorizedServer(user, serverId, "servers:files:read");
    const configured = server.fileRoots ?? [];
    return {
      serverId: server.id,
      name: server.name,
      os: server.os,
      connector: server.connector,
      separator: server.os === "windows" ? "\\" : "/",
      configuredRoots: configured,
      roots: effectiveFileRoots(server),
      defaultRoots: DEFAULT_FILE_ROOTS[server.os],
      usesDefaults: configured.length === 0,
    };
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
      if (user.role !== "root" && user.role !== "admin") throw new AccessError("La ejecución administrativa requiere rol Root o Admin");
      const { server, connector, credentials } = await this.connectorInvocation.resolve(user, serverId, {
        permission: "servers:terminal",
        capability: "terminal",
        capabilityMessage: "La terminal SSH no está disponible",
        requiredConnector: { kind: "ssh", message: "La operación administrativa requiere un servidor SSH" },
      });
      authorized = true;
      let ended = false;
      const endSession = () => {
        if (ended) return;
        ended = true;
        this.repository.addAudit(user.id, "server.terminal.closed", "server", server.id, {
          sessionId, durationMs: Date.now() - startedAt,
        }).catch(() => undefined);
        onClose();
      };
      const terminal = await connector.openTerminal(server, credentials, onData, endSession);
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
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.diagnostic, "system.info", {}, (connector, server, credentials) => connector.systemInfo(server, credentials));
  }

  async listeningPorts(user: User, serverId: string): Promise<ListeningPort[]> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.diagnostic, "ports.listening", {}, (connector, server, credentials) => connector.listeningPorts(server, credentials));
  }

  async findPort(user: User, serverId: string, port: number): Promise<PortProcessInfo | null> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.diagnostic, "port.process", details, async (connector, server, credentials) => {
      const validPort = parseDiagnostic(diagnosticPortSchema, port, "El puerto no es válido");
      details.port = validPort;
      return connector.processByPort(server, credentials, validPort);
    });
  }

  async listProcesses(user: User, serverId: string, options: ProcessQuery = {}): Promise<ProcessInfo[]> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.diagnostic, "processes.list", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(diagnosticProcessSchema, options ?? {}, "Los parámetros de procesos no son válidos");
      details.sortBy = query.sortBy ?? "cpu";
      details.limit = query.limit ?? 25;
      details.filterApplied = Boolean(query.filter);
      return connector.listProcesses(server, credentials, query);
    });
  }

  async diskUsage(user: User, serverId: string): Promise<DiskUsageEntry[]> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.diagnostic, "disk.usage", {}, (connector, server, credentials) => connector.diskUsage(server, credentials));
  }

  async tailLog(user: User, serverId: string, input: TailLogInput = {}): Promise<LogTail> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.diagnostic, "logs.tail", details, async (connector, server, credentials) => {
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
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.diagnostic, "logs.search", details, async (connector, server, credentials) => {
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
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.diagnostic, "logs.sources", {}, (connector, server, credentials) => connector.logSources(server, credentials));
  }

  async listDirectory(user: User, serverId: string, input: { path: string; limit?: number }): Promise<RemoteDirectoryListing> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.connectorInvocation.invoke(user, serverId, filesInvocationPolicy("servers:files:read"), "files.list", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(fileDirectorySchema, input ?? {}, "Los parámetros del listado no son válidos");
      const resolved = resolveAllowedRemotePath(server, query.path, true);
      details.path = resolved.path.slice(0, 500);
      details.limit = query.limit ?? 100;
      return connector.listDirectory(server, credentials, { ...resolved, limit: query.limit ?? 100 });
    });
  }

  async readTextFile(user: User, serverId: string, input: { path: string }): Promise<RemoteTextFile> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.connectorInvocation.invoke(user, serverId, filesInvocationPolicy("servers:files:read"), "files.read", details, async (connector, server, credentials) => {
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
    return this.connectorInvocation.invoke(user, serverId, filesInvocationPolicy("servers:files:read"), "files.search", details, async (connector, server, credentials) => {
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
    return this.connectorInvocation.invoke(user, serverId, filesInvocationPolicy("servers:files:read"), "files.folder_usage", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(z.object({ path: pathInputSchema }).strict(), input ?? {}, "La ruta no es válida");
      const resolved = resolveAllowedRemotePath(server, query.path, true);
      details.path = resolved.path.slice(0, 500);
      return connector.folderUsage(server, credentials, resolved);
    });
  }

  async getPermissions(user: User, serverId: string, input: { path: string }): Promise<FilePermissionInfo> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.connectorInvocation.invoke(user, serverId, filesInvocationPolicy("servers:files:read"), "files.permissions", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(z.object({ path: pathInputSchema }).strict(), input ?? {}, "La ruta no es válida");
      const resolved = resolveAllowedRemotePath(server, query.path, true);
      details.path = resolved.path.slice(0, 500);
      return connector.getPermissions(server, credentials, resolved);
    });
  }

  async listShares(user: User, serverId: string): Promise<SharedFolderInfo[]> {
    return this.connectorInvocation.invoke(user, serverId, filesInvocationPolicy("servers:files:read"), "shares.list", {}, (connector, server, credentials) => connector.listShares(server, credentials));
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

  async writeTextFile(user: User, serverId: string, input: FileChangeInput): Promise<FileChangeRequest> {
    return this.requestFileChange(user, serverId, "write_text_file", input);
  }

  async copyPath(user: User, serverId: string, input: FileChangeInput): Promise<FileChangeRequest> {
    return this.requestFileChange(user, serverId, "copy_path", input);
  }

  async movePath(user: User, serverId: string, input: FileChangeInput): Promise<FileChangeRequest> {
    return this.requestFileChange(user, serverId, "move_path", input);
  }

  async deletePath(user: User, serverId: string, input: FileChangeInput): Promise<FileChangeRequest> {
    return this.requestFileChange(user, serverId, "delete_path", input);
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
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "certificates.list", {}, (connector, server, credentials) => connector.listCertificates(server, credentials));
  }

  async listPackages(user: User, serverId: string, input: { filter?: string; limit?: number } = {}): Promise<PackageInfo[]> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "packages.list", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(packageQuerySchema, input ?? {}, "Los parámetros de paquetes no son válidos");
      const limit = query.limit ?? 100;
      details.limit = limit;
      details.filterApplied = Boolean(query.filter);
      return connector.listPackages(server, credentials, { ...(query.filter ? { filter: query.filter } : {}), limit });
    });
  }

  async pendingUpdates(user: User, serverId: string): Promise<PackageUpdate[]> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "packages.updates", {}, (connector, server, credentials) => connector.pendingUpdates(server, credentials));
  }

  async listFirewallRules(user: User, serverId: string, input: { limit?: number } = {}): Promise<FirewallRuleInfo[]> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "firewall.rules", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(z.object({ limit: inventoryLimitSchema }).strict(), input ?? {}, "El límite no es válido");
      const limit = query.limit ?? 100;
      details.limit = limit;
      return connector.listFirewallRules(server, credentials, limit);
    });
  }

  async listScheduledTasks(user: User, serverId: string, input: { limit?: number } = {}): Promise<ScheduledTaskInfo[]> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "scheduled_tasks.list", details, async (connector, server, credentials) => {
      const query = parseDiagnostic(z.object({ limit: inventoryLimitSchema }).strict(), input ?? {}, "El límite no es válido");
      const limit = query.limit ?? 100;
      details.limit = limit;
      return connector.listScheduledTasks(server, credentials, limit);
    });
  }

  async iisInventory(user: User, serverId: string): Promise<IisInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "iis.inventory", {}, async (connector, server, credentials) => {
      if (typeof connector.getIisInventory !== "function") return { supported: false, sites: [], appPools: [], applications: [], virtualDirectories: [] };
      return connector.getIisInventory(server, credentials);
    });
  }

  async listIisPublishTargets(user: User, serverId: string) {
    this.require(user, "servers:inventory:read");
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "iis.publish_targets", {}, async (connector, server, credentials) => {
      if (server.os !== "windows" || typeof connector.getIisInventory !== "function") {
        return { supported: false, serverId: server.id, targets: [], excluded: [] };
      }
      const inventory = await connector.getIisInventory(server, credentials);
      if (!inventory.supported) return { supported: false, serverId: server.id, targets: [], excluded: [] };
      const pathAllowed = (physicalPath: string | null): string | null => {
        if (!physicalPath) return null;
        try {
          return resolveAllowedRemotePath(server, physicalPath, true).path;
        } catch {
          return null;
        }
      };
      const targets: Array<{
        kind: "site" | "application" | "virtual_directory";
        siteName: string;
        targetPath: string;
        physicalPath: string;
        state: string | null;
        applicationPool: string | null;
      }> = [];
      const excluded: Array<{ kind: string; siteName: string; targetPath: string; physicalPath: string | null; reason: string }> = [];
      for (const site of inventory.sites) {
        const normalized = pathAllowed(site.physicalPath);
        if (normalized) {
          targets.push({ kind: "site", siteName: site.name, targetPath: "/", physicalPath: normalized, state: site.state, applicationPool: null });
        } else {
          excluded.push({ kind: "site", siteName: site.name, targetPath: "/", physicalPath: site.physicalPath, reason: site.physicalPath ? "physicalPath fuera de las rutas permitidas" : "sin physicalPath" });
        }
      }
      const siteStates = new Map(inventory.sites.map((site) => [site.name.toLowerCase(), site.state]));
      for (const application of inventory.applications) {
        const targetPath = normalizeIisPath(application.path);
        const normalized = pathAllowed(application.physicalPath);
        if (normalized) {
          targets.push({
            kind: "application",
            siteName: application.siteName,
            targetPath,
            physicalPath: normalized,
            state: siteStates.get(application.siteName.toLowerCase()) ?? null,
            applicationPool: application.applicationPool,
          });
        } else {
          excluded.push({ kind: "application", siteName: application.siteName, targetPath, physicalPath: application.physicalPath, reason: application.physicalPath ? "physicalPath fuera de las rutas permitidas" : "sin physicalPath" });
        }
      }
      for (const virtualDirectory of inventory.virtualDirectories) {
        const targetPath = normalizeIisPath(virtualDirectory.path);
        const normalized = pathAllowed(virtualDirectory.physicalPath);
        if (normalized) {
          targets.push({
            kind: "virtual_directory",
            siteName: virtualDirectory.siteName,
            targetPath,
            physicalPath: normalized,
            state: siteStates.get(virtualDirectory.siteName.toLowerCase()) ?? null,
            applicationPool: virtualDirectory.applicationPool,
          });
        } else {
          excluded.push({ kind: "virtual_directory", siteName: virtualDirectory.siteName, targetPath, physicalPath: virtualDirectory.physicalPath, reason: virtualDirectory.physicalPath ? "physicalPath fuera de las rutas permitidas" : "sin physicalPath" });
        }
      }
      return { supported: true, serverId: server.id, targets, excluded };
    });
  }

  async createIisWebPage(user: User, serverId: string, input: unknown) {
    this.require(user, "servers:write");
    const parsed = parseDiagnostic(iisWebPageCreateSchema, input ?? {}, "Los parámetros de la página web IIS no son válidos");
    if (!isCompleteHtmlDocument(parsed.html)) throw new ValidationError("La página web debe ser un documento HTML completo");
    const targetPath = normalizeIisPath(parsed.targetPath);
    const target = await this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "iis.publish_target", {
      siteName: parsed.siteName,
      targetPath,
    }, async (connector, server, credentials) => {
      if (server.os !== "windows" || typeof connector.getIisInventory !== "function") {
        throw new ValidationError("IIS solo está disponible en servidores Windows con WinRM");
      }
      const inventory = await connector.getIisInventory(server, credentials);
      if (!inventory.supported) throw new ValidationError("IIS no está instalado o no está disponible en el servidor");
      const site = inventory.sites.find((item) => item.name.toLowerCase() === parsed.siteName.toLowerCase());
      if (!site) throw new ValidationError("Sitio IIS no encontrado");
      if (targetPath === "/") {
        const physicalPath = site.physicalPath ? resolveAllowedRemotePath(server, site.physicalPath, true).path : null;
        if (!physicalPath) throw new ValidationError("El sitio IIS no tiene ruta física");
        return { kind: "site" as const, siteName: site.name, targetPath: "/", physicalPath, state: site.state, applicationPool: null };
      }
      const application = inventory.applications.find((item) => item.siteName.toLowerCase() === site.name.toLowerCase() && normalizeIisPath(item.path) === targetPath);
      if (application) {
        if (!application.physicalPath) throw new ValidationError("La aplicación IIS no tiene ruta física");
        return {
          kind: "application" as const,
          siteName: site.name,
          targetPath,
          physicalPath: resolveAllowedRemotePath(server, application.physicalPath, true).path,
          state: site.state,
          applicationPool: application.applicationPool,
        };
      }
      const virtualDirectory = inventory.virtualDirectories.find((item) => item.siteName.toLowerCase() === site.name.toLowerCase() && normalizeIisPath(item.path) === targetPath);
      if (virtualDirectory) {
        if (!virtualDirectory.physicalPath) throw new ValidationError("El directorio virtual IIS no tiene ruta física");
        return {
          kind: "virtual_directory" as const,
          siteName: site.name,
          targetPath,
          physicalPath: resolveAllowedRemotePath(server, virtualDirectory.physicalPath, true).path,
          state: site.state,
          applicationPool: virtualDirectory.applicationPool,
        };
      }
      throw new ValidationError("Aplicación o directorio virtual IIS no encontrado");
    });
    const auditDetails: Record<string, string | number | boolean | null> = {
      siteName: target.siteName,
      targetPath: target.targetPath,
      kind: target.kind,
      fileName: parsed.fileName,
    };
    return this.connectorInvocation.invoke(user, serverId, filesInvocationPolicy("servers:write"), "files.web_page_iis", auditDetails, async (connector, server, credentials) => {
      const directory = resolveAllowedRemotePath(server, joinWindowsSubfolder(target.physicalPath, parsed.subfolder), true);
      const joined = `${directory.path}${directory.path.endsWith("\\") ? "" : "\\"}${parsed.fileName}`;
      const filePath = resolveAllowedRemotePath(server, joined, false);
      const sameDirectory = directory.path.toLowerCase() === directory.root.toLowerCase();
      if (!sameDirectory) {
        if (typeof connector.createFolder !== "function") throw new ConnectorError("La creación de carpetas no está disponible");
        await connector.createFolder(server, credentials, { root: filePath.root, path: directory.path });
      }
      if (typeof connector.writeTextFile !== "function") throw new ConnectorError("La publicación de páginas web no está disponible");
      await connector.writeTextFile(server, credentials, {
        root: filePath.root,
        path: filePath.path,
        content: parsed.html,
        overwrite: parsed.overwrite ?? true,
      });
      const bytesWritten = Buffer.byteLength(parsed.html, "utf8");
      auditDetails.directory = directory.path.slice(0, 500);
      auditDetails.bytes = bytesWritten;
      return {
        serverId: server.id,
        kind: target.kind,
        siteName: target.siteName,
        targetPath: target.targetPath,
        siteState: target.state,
        applicationPool: target.applicationPool,
        root: filePath.root,
        physicalPath: target.physicalPath,
        directory: directory.path,
        fileName: parsed.fileName,
        path: filePath.path,
        bytesWritten,
        deployed: true,
      };
    });
  }

  async windowsDetails(user: User, serverId: string): Promise<WindowsDetails> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.details", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsDetails !== "function") {
        return { supported: false, os: null, hardware: null, bios: null, licensing: [], physicalDisks: [] };
      }
      return connector.getWindowsDetails(server, credentials);
    });
  }

  async windowsFeatures(user: User, serverId: string): Promise<WindowsFeaturesInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.features", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsFeatures !== "function") return { supported: false, source: null, features: [] };
      return connector.getWindowsFeatures(server, credentials);
    });
  }

  async windowsVolumes(user: User, serverId: string): Promise<WindowsVolumesInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.volumes", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsVolumes !== "function") return { supported: false, bitLockerAvailable: false, volumes: [] };
      return connector.getWindowsVolumes(server, credentials);
    });
  }

  async windowsHotfixes(user: User, serverId: string): Promise<WindowsHotfixesInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.hotfixes", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsHotfixes !== "function") return { supported: false, hotfixes: [] };
      return connector.getWindowsHotfixes(server, credentials);
    });
  }

  async windowsFirewallPolicy(user: User, serverId: string): Promise<WindowsFirewallPolicy> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.firewall_policy", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsFirewallPolicy !== "function") return { supported: false, profiles: [], rules: [], truncated: false };
      return connector.getWindowsFirewallPolicy(server, credentials);
    });
  }

  async windowsVss(user: User, serverId: string): Promise<WindowsVssInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.vss", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsVssInventory !== "function") return { supported: false, vssAvailable: false, shadowCopies: [], shadowStorage: [] };
      return connector.getWindowsVssInventory(server, credentials);
    });
  }

  async windowsSessions(user: User, serverId: string): Promise<WindowsSessionsInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.sessions", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsSessions !== "function") return { supported: false, sessions: [] };
      return connector.getWindowsSessions(server, credentials);
    });
  }

  async windowsNetworkProfiles(user: User, serverId: string): Promise<WindowsNetworkProfilesInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.network_profiles", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsNetworkProfiles !== "function") return { supported: false, profiles: [] };
      return connector.getWindowsNetworkProfiles(server, credentials);
    });
  }

  async windowsLocalUsers(user: User, serverId: string): Promise<WindowsLocalUsersInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.local_users", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsLocalUsers !== "function") return { supported: false, users: [], groups: [] };
      return connector.getWindowsLocalUsers(server, credentials);
    });
  }

  async windowsUpdateCompliance(user: User, serverId: string): Promise<WindowsUpdateCompliance> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.update_compliance", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsUpdateCompliance !== "function") {
        return { supported: false, pending: [], history: [], rebootRequired: false, truncated: false, lastSearchAt: null };
      }
      return connector.getWindowsUpdateCompliance(server, credentials);
    });
  }

  async windowsDisks(user: User, serverId: string): Promise<WindowsDisksInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.disks", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsDisksInventory !== "function") return { supported: false, smartAvailable: false, disks: [] };
      return connector.getWindowsDisksInventory(server, credentials);
    });
  }

  async windowsDiskQuotas(user: User, serverId: string): Promise<WindowsDiskQuotasInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.disk_quotas", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsDiskQuotasInventory !== "function") return { supported: false, quotasAvailable: false, quotas: [] };
      return connector.getWindowsDiskQuotasInventory(server, credentials);
    });
  }

  async windowsCertificates(user: User, serverId: string): Promise<WindowsCertificatesInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.certificates", {}, async (connector, server, credentials) => {
      if (typeof connector.getWindowsCertificates !== "function") return { supported: false, certificates: [] };
      return connector.getWindowsCertificates(server, credentials);
    });
  }

  async rebootRequired(user: User, serverId: string): Promise<RebootStatus> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "system.reboot_required", {}, (connector, server, credentials) => connector.rebootRequired(server, credentials));
  }

  async timeSync(user: User, serverId: string): Promise<TimeSyncStatus> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "system.time_sync", {}, (connector, server, credentials) => connector.timeSync(server, credentials));
  }

  async listConnections(user: User, serverId: string, input: { limit?: number } = {}): Promise<NetworkConnectionInfo[]> {
    const details: Record<string, string | number | boolean | null> = {};
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "network.connections", details, async (connector, server, credentials) => {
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
    return operationCatalog.map((operation) => {
      const metadata = operationMetadata(operation);
      return {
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
        supportsRollback: operation.supportsRollback,
        requiredApprovals: metadata.requiredApprovals,
        maxOutputBytes: metadata.maxOutputBytes,
        idempotent: metadata.idempotent,
        warnings: metadata.warnings,
        examples: metadata.examples,
        allowed: can(user, operation.permission),
        paramsSchema: metadata.paramsSchema,
      };
    });
  }

  async listRunbooks(user: User) {
    this.require(user, "servers:read");
    return { runbooks: runbookCatalog, integrity: runbookCatalogIntegrity };
  }

  async getOperationCatalogIntegrity(user: User) {
    this.require(user, "servers:read");
    const pinned = config.operationCatalogDigest.toLowerCase();
    return {
      ...operationCatalogIntegrity,
      pinned: Boolean(pinned),
      matchesPinned: pinned ? pinned === operationCatalogIntegrity.digest : null,
    };
  }

  private async notifyOperation(
    event: string,
    operation: OperationRequest,
    extra: { actorId?: string; target?: string; approvalCount?: number; requiredApprovals?: number; status?: string },
  ): Promise<void> {
    const urls = validWebhookUrls(config.notificationWebhookUrls);
    if (!urls.length) return;
    let summary: string | null = null;
    let target: string | null = extra.target ?? null;
    try {
      const plan = JSON.parse(operation.planJson) as { summary?: unknown; target?: unknown };
      if (!target && typeof plan.target === "string") target = plan.target;
      if (typeof plan.summary === "string") summary = plan.summary;
    } catch {
      // Plan inválido: la notificación sigue siendo válida con los campos básicos.
    }
    try {
      await sendWebhookNotifications(urls, {
        event,
        operationId: operation.id,
        operationType: operation.operationId,
        serverId: operation.serverId,
        serverName: operation.serverName,
        status: extra.status ?? operation.status,
        target,
        summary,
        approvalCount: extra.approvalCount ?? operation.approvalCount ?? null,
        requiredApprovals: extra.requiredApprovals ?? operation.requiredApprovals ?? null,
        actorId: extra.actorId ?? null,
        timestamp: new Date().toISOString(),
      });
    } catch {
      // Las notificaciones son best-effort: nunca afectan la solicitud, aprobación o ejecución.
    }
  }

  private redactOperation(operation: OperationRequest): OperationRequest {
    const definition = getOperationDefinition(operation.operationId);
    if (!definition?.secretParams?.length) return operation;
    return { ...operation, paramsJson: redactOperationParamsJson(definition.secretParams, operation.paramsJson) };
  }

  async listOperations(user: User): Promise<OperationRequest[]> {
    this.require(user, "servers:read");
    const operations = await this.repository.listOperations({
      allowedServerIds: user.allowedServerIds,
      ...(can(user, "actions:approve") ? {} : { requestedBy: user.id }),
    });
    return operations.map((operation) => this.redactOperation(operation));
  }

  async getOperation(user: User, id: string): Promise<OperationRequest> {
    this.require(user, "servers:read");
    const operation = await this.repository.getOperation(id, {
      allowedServerIds: user.allowedServerIds,
      ...(can(user, "actions:approve") ? {} : { requestedBy: user.id }),
    });
    if (!operation) throw new MissingEntityError("Solicitud de operación no encontrada");
    return this.redactOperation(operation);
  }

  async listOperationWindows(user: User): Promise<OperationWindow[]> {
    this.require(user, "servers:read");
    const windows = await this.repository.listOperationWindows();
    return windows.filter((window) => window.serverId === null || user.allowedServerIds === null || user.allowedServerIds.includes(window.serverId));
  }

  async createOperationWindow(user: User, input: { name: string; kind: string; serverId?: string | null; startsAt: string; endsAt: string }): Promise<OperationWindow> {
    this.require(user, "settings:manage");
    const parsedInput = operationWindowInputSchema.safeParse(input);
    if (!parsedInput.success) throw new ValidationError(parsedInput.error.issues[0]?.message ?? "Datos de la ventana no válidos");
    const { name, kind, serverId: requestedServerId, startsAt: startsAtRaw, endsAt: endsAtRaw } = parsedInput.data;
    const startsAt = new Date(startsAtRaw);
    const endsAt = new Date(endsAtRaw);
    if (Number.isNaN(startsAt.getTime()) || Number.isNaN(endsAt.getTime())) throw new ValidationError("Las fechas de la ventana no son válidas");
    if (endsAt.getTime() <= startsAt.getTime()) throw new ValidationError("La ventana debe terminar después de iniciar");
    if (endsAt.getTime() - startsAt.getTime() > 90 * 24 * 60 * 60 * 1000) throw new ValidationError("La ventana no puede superar 90 días");
    const serverId = requestedServerId ?? null;
    if (serverId) {
      const server = await this.repository.getServer(serverId);
      if (!server) throw new MissingEntityError("Servidor no encontrado");
      if (user.allowedServerIds !== null && !user.allowedServerIds.includes(serverId)) throw new AccessError("La ventana está fuera de tu alcance");
    }
    const created = await this.repository.createOperationWindow({
      name,
      kind,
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

  private operationConnector(server: ServerRecord, definition: OperationDefinition): ServerConnector {
    const connector = this.connectors[server.connector];
    if (!connector) throw new ConnectorError("La operación no está disponible para este servidor");
    if (!connectorSupports(connector, definition.connectorCapability)) {
      throw new ConnectorError("El conector no admite operaciones controladas");
    }
    return connector;
  }

  private async prepareOperation(user: User, input: { operationId: string; serverId: string; params?: Record<string, unknown>; breakGlass?: boolean }) {
    const definition = getOperationDefinition(input.operationId);
    if (!definition) throw new ValidationError("Operación no permitida");
    const server = await this.authorizedServer(user, input.serverId, "actions:request");
    if (server.os !== definition.os || server.connector !== definition.connector) {
      throw new ValidationError("La operación no aplica al servidor seleccionado");
    }
    const parsed = parseControlledOperationParams(definition, input.params ?? {});
    if (!parsed.success) throw new ValidationError(parsed.message);
    const params = parsed.params;
    const breakGlass = input.breakGlass === true;
    if (breakGlass && user.role !== "root") throw new AccessError("Solo el rol Root puede usar break-glass");
    await this.ensureOperationAllowed(server.id, new Date(), breakGlass);
    const connector = this.operationConnector(server, definition);
    const credentials = this.credentials(server.credentialCiphertext);
    const timeoutMs = Math.min(definition.timeoutMs, config.operationTimeoutMs);
    const context = { connector, server, credentials, params };
    let state: OperationState;
    try {
      state = await withTimeout(
        definition.readState(context),
        timeoutMs,
        "Tiempo de preparación de la operación agotado",
      );
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      console.error(`Fallo al preparar operación (${definition.id}) con ${server.host}: ${detail.slice(0, 400)}`);
      throw new ConnectorError("No se pudo preparar la operación en el servidor");
    }
    try {
      definition.validateState?.(state, context);
    } catch (error) {
      if (error instanceof OperationPreconditionError) throw new ValidationError(error.message);
      throw error;
    }
    const requestedValue = definition.requestedValue(params, state.value);
    const summary = (definition.summarize as (value: Record<string, unknown>) => string)(params);
    const requiredApprovals = operationRequiredApprovals(definition);
    const warnings = operationWarnings(definition);
    const activeOperations = await this.repository.listOperations({ allowedServerIds: [server.id] });
    for (const active of activeOperations) {
      if (!["pending", "queued", "running"].includes(active.status)) continue;
      try {
        const activePlan = JSON.parse(active.planJson) as { target?: unknown };
        if (typeof activePlan.target === "string" && activePlan.target === state.target) {
          throw new ValidationError("Ya existe una operación activa sobre el mismo recurso");
        }
      } catch (error) {
        if (error instanceof ValidationError) throw error;
      }
    }
    return { definition, server, params, breakGlass, state, requestedValue, summary, requiredApprovals, warnings };
  }

  async previewOperation(user: User, input: { operationId: string; serverId: string; params?: Record<string, unknown>; breakGlass?: boolean }) {
    this.require(user, "actions:request");
    const parsedInput = operationPreviewSchema.safeParse(input);
    if (!parsedInput.success) throw new ValidationError(parsedInput.error.issues[0]?.message ?? "Parámetros de vista previa no válidos");
    const prepared = await this.prepareOperation(user, {
      operationId: parsedInput.data.operationId,
      serverId: parsedInput.data.serverId,
      params: parsedInput.data.params ?? {},
      ...(parsedInput.data.breakGlass !== undefined ? { breakGlass: parsedInput.data.breakGlass } : {}),
    });
    const { definition, state, requestedValue, summary, requiredApprovals, warnings } = prepared;
    return {
      dryRun: true,
      operationId: definition.id,
      version: definition.version,
      title: definition.title,
      risk: definition.risk,
      summary,
      target: state.target,
      before: state.value,
      requested: requestedValue,
      impact: { before: state.value, requested: requestedValue },
      warnings,
      requiredApprovals,
      supportsRollback: definition.supportsRollback,
      maxOutputBytes: definition.maxOutputBytes,
    };
  }

  async requestOperation(user: User, input: { operationId: string; serverId: string; params?: Record<string, unknown>; justification: string; ticket: string; breakGlass?: boolean }): Promise<OperationRequest> {
    this.require(user, "actions:request");
    const parsedInput = operationRequestSchema.safeParse(input);
    if (!parsedInput.success) throw new ValidationError(parsedInput.error.issues[0]?.message ?? "Parámetros de operación no válidos");
    const { operationId, serverId, params: rawParams, justification, ticket, breakGlass: breakGlassInput } = parsedInput.data;
    const prepared = await this.prepareOperation(user, {
      operationId,
      serverId,
      params: rawParams ?? {},
      ...(breakGlassInput !== undefined ? { breakGlass: breakGlassInput } : {}),
    });
    const { definition, server, params, state, requestedValue, summary, requiredApprovals, warnings } = prepared;
    const plan = {
      operationId: definition.id,
      version: definition.version,
      summary,
      target: state.target,
      before: state.value,
      requested: requestedValue,
      warnings,
      requiredApprovals,
      impact: { before: state.value, requested: requestedValue },
      ...(state.snapshot !== undefined ? { snapshot: state.snapshot } : {}),
    };
    const pending = await this.repository.createOperation({
      operationId: definition.id,
      serverId: server.id,
      params: protectOperationParams(definition.secretParams, params),
      plan,
      requestedBy: user,
      justification,
      ticket,
      breakGlass: prepared.breakGlass,
      requiredApprovals,
    });
    await this.repository.addAudit(user.id, "operation.requested", "operation", pending.id, {
      operationId: definition.id,
      serverId: server.id,
      risk: definition.risk,
      target: state.target,
      ticket,
      breakGlass: prepared.breakGlass,
      requiredApprovals,
    });
    if (prepared.breakGlass) {
      await this.repository.addAudit(user.id, "operation.break_glass.used", "operation", pending.id, {
        operationId: definition.id,
        serverId: server.id,
        ticket,
      });
    }
    await this.notifyOperation("operation.requested", pending, { actorId: user.id, target: state.target });
    return this.redactOperation(pending);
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
    if (!decided) {
      if ((current.approverIds ?? []).includes(user.id)) throw new ValidationError("Tu cuenta ya aprobó esta solicitud");
      throw new MissingEntityError("La solicitud ya fue revisada");
    }
    const approvalCount = decided.approvalCount ?? 1;
    const requiredApprovals = decided.requiredApprovals ?? 1;
    if (decided.status === "pending") {
      await this.repository.addAudit(user.id, "operation.approval.recorded", "operation", id, {
        operationId: decided.operationId,
        serverId: decided.serverId,
        approvalCount,
        requiredApprovals,
      });
      await this.notifyOperation("operation.approval.recorded", decided, { actorId: user.id, approvalCount, requiredApprovals });
      return this.redactOperation(decided);
    }
    await this.repository.addAudit(user.id, "operation.approved", "operation", id, {
      operationId: decided.operationId,
      serverId: decided.serverId,
      maxAttempts: decided.maxAttempts,
      approvalCount,
      requiredApprovals,
    });
    await this.notifyOperation("operation.approved", decided, { actorId: user.id, approvalCount, requiredApprovals });
    return this.redactOperation(decided);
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
    await this.notifyOperation("operation.cancelled", cancelled, { actorId: user.id });
    return this.redactOperation(cancelled);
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
      if (!original.paramsJson || typeof original.paramsJson !== "string") throw new Error("paramsJson inválido");
      const parsedOriginal = JSON.parse(original.paramsJson) as unknown;
      if (!parsedOriginal || typeof parsedOriginal !== "object" || Array.isArray(parsedOriginal)) throw new Error("paramsJson inválido");
      params = revealOperationParams(
        getOperationDefinition(original.operationId)?.secretParams,
        parsedOriginal as Record<string, unknown>,
      );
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
    await this.notifyOperation("operation.rejected", decided, { actorId: user.id });
    return this.redactOperation(decided);
  }

  async processNextQueuedOperation(workerId: string, now = new Date()): Promise<boolean> {
    return this.operationQueue.processNext(workerId, async (operation) => {
      const outcome = await this.executeClaimedOperation(operation);
      const willRetry = outcome.status === "failed" && outcome.retryable && operation.attempts < operation.maxAttempts;
      const event = outcome.status === "succeeded" ? "operation.succeeded" : willRetry ? "operation.retry.scheduled" : "operation.failed";
      await this.notifyOperation(event, operation, {
        status: outcome.status === "succeeded" ? "succeeded" : willRetry ? "queued" : "failed",
      });
      return outcome;
    }, now);
  }

  private async executeClaimedOperation(operation: OperationRequest): Promise<OperationExecutionOutcome> {
    const failed = (message: string, audit: OperationAuditDetails, retryable = false, errorSummary = message): OperationExecutionOutcome => ({
      status: "failed",
      result: serializeOperationResult({
        operationId: operation.operationId,
        auditRef: `operation:${operation.id}`,
        status: "failed",
        error: message,
      }, DEFAULT_OPERATION_MAX_OUTPUT_BYTES),
      audit,
      retryable,
      errorSummary,
    });
    const baseAudit: OperationAuditDetails = { operationId: operation.operationId, serverId: operation.serverId, rollback: "not_attempted" };
    const definition = getOperationDefinition(operation.operationId);
    if (!definition) return failed("Operación no soportada", baseAudit);
    const server = await this.repository.getServer(operation.serverId);
    if (!server) return failed("Servidor no encontrado", baseAudit);
    let connector: ServerConnector;
    let credentials: ServerCredentials;
    try {
      connector = this.operationConnector(server, definition);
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
    if (!rawParams || typeof rawParams !== "object" || Array.isArray(rawParams)) {
      return failed("Parámetros inválidos", baseAudit);
    }
    try {
      rawParams = revealOperationParams(definition.secretParams, rawParams as Record<string, unknown>);
    } catch {
      return failed("Parámetros inválidos", baseAudit);
    }
    const parsed = parseControlledOperationParams(definition, rawParams);
    if (!parsed.success) return failed("Parámetros inválidos", baseAudit);
    const params = parsed.params;
    const context = { connector, server, credentials, params };
    const summary = (definition.summarize as (value: Record<string, unknown>) => string)(params);
    let requestedValue: OperationStateValue = definition.id === "windows.firewall.rule.update"
      ? ""
      : definition.requestedValue(params);
    const timeoutMs = Math.min(definition.timeoutMs, config.operationTimeoutMs);
    let previousValue: OperationStateValue | undefined;
    let previousSnapshot: unknown;
    let target = "";
    let rollback: "not_needed" | "not_supported" | "succeeded" | "failed" = "not_needed";
    try {
      const before = await withTimeout(
        definition.readState(context),
        timeoutMs,
        "Tiempo de lectura del estado inicial agotado",
      );
      definition.validateState?.(before, context);
      requestedValue = definition.requestedValue(params, before.value);
      previousValue = before.value;
      previousSnapshot = before.snapshot;
      target = before.target;
      await withTimeout(
        definition.apply(context, requestedValue, { revert: false }),
        timeoutMs,
        "Tiempo de ejecución de la operación agotado",
      );
      const after = await withTimeout(
        definition.readState(context),
        timeoutMs,
        "Tiempo de verificación de la operación agotado",
      );
      target = after.target;
      if (after.value !== requestedValue) throw new Error("La verificación posterior no coincide con el estado solicitado");
      const result = {
        operationId: definition.id,
        auditRef: `operation:${operation.id}`,
        status: "succeeded",
        summary,
        target,
        changes: { before: previousValue, requested: requestedValue, observed: after.value },
        before: previousValue,
        requested: requestedValue,
        observed: after.value,
        verified: true,
        ...(typeof after.value === "boolean" ? { enabled: after.value } : {}),
        ...(definition.resultExtras ? definition.resultExtras(after) : {}),
      };
      return {
        status: "succeeded",
        result: serializeOperationResult(result, definition.maxOutputBytes),
        audit: { operationId: definition.id, serverId: operation.serverId, target, verified: true },
      };
    } catch (error) {
      if (previousValue !== undefined) {
        if (definition.supportsRollback) {
          try {
            await withTimeout(
              definition.apply(context, previousValue, { revert: true, snapshot: previousSnapshot }),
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
      let safeDetail = detail.replace(/[\u0000-\u001f\u007f]+/g, " ").trim().slice(0, 300);
      for (const field of definition.secretParams ?? []) {
        const secret = params[field];
        if (typeof secret === "string" && secret.length >= 4) {
          safeDetail = safeDetail.split(secret).join("[redacted]");
        }
      }
      console.error(`Fallo al ejecutar operación (${definition.id}) con ${server.host}: ${safeDetail.slice(0, 400)}`);
      return {
        status: "failed",
        result: serializeOperationResult({
          operationId: definition.id,
          auditRef: `operation:${operation.id}`,
          status: "failed",
          summary,
          target,
          changes: {
            before: previousValue ?? null,
            requested: requestedValue,
            observed: null,
          },
          before: previousValue ?? null,
          requested: requestedValue,
          error: "No se pudo completar la operación",
          ...(safeDetail ? { errorDetail: safeDetail } : {}),
          rollback,
        }, definition.maxOutputBytes),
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
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.diagnostic, "system.users", {}, (connector, server, credentials) => connector.systemUsers(server, credentials));
  }

  async networkInfo(user: User, serverId: string): Promise<NetworkInfo> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.diagnostic, "network.info", {}, (connector, server, credentials) => connector.networkInfo(server, credentials));
  }

  async networkProbe(user: User, serverId: string, input: { mode: string; target: string; port?: number }): Promise<NetworkProbeResult> {
    let query: ReturnType<typeof validateNetworkProbe>;
    try {
      query = validateNetworkProbe(input);
    } catch (error) {
      throw new ValidationError(error instanceof Error ? error.message : "Parámetros de diagnóstico de red no válidos");
    }
    return this.connectorInvocation.invoke(
      user,
      serverId,
      connectorInvocationPresets.diagnostic,
      `network.probe.${query.mode}`,
      { mode: query.mode, target: query.target, port: query.port },
      (connector, server, credentials) => connector.networkProbe(server, credentials, {
        mode: query.mode,
        target: query.target,
        ...(query.port !== null ? { port: query.port } : {}),
      }),
    );
  }

  async windowsEventExport(
    user: User,
    serverId: string,
    input: {
      logName: "Application" | "System" | "Security";
      level?: "critical" | "error" | "warning" | "info" | "debug";
      since?: string;
      maxEvents?: number;
      format?: "jsonl" | "csv";
    },
  ): Promise<WindowsEventLogExport> {
    const parsed = windowsEventExportSchema.safeParse(input ?? {});
    if (!parsed.success) throw new ValidationError(parsed.error.issues[0]?.message ?? "Los parámetros de exportación de eventos no son válidos");
    const query = parsed.data;
    const maxEvents = query.maxEvents ?? 50;
    const format: "jsonl" | "csv" = query.format ?? "jsonl";
    const details: Record<string, string | number | boolean | null> = { logName: query.logName, maxEvents, format };
    if (query.level) details.level = query.level;
    if (query.since) details.since = query.since;
    return this.connectorInvocation.invoke(
      user,
      serverId,
      connectorInvocationPresets.diagnostic,
      "windows.event_export",
      details,
      async (connector, server, credentials) => {
        if (typeof connector.exportEventLog !== "function") {
          return { supported: false, source: null, format, lineCount: 0, truncated: false, content: "" };
        }
        return connector.exportEventLog(server, credentials, {
          logName: query.logName,
          ...(query.level ? { level: query.level } : {}),
          ...(query.since ? { since: query.since } : {}),
          maxEvents,
          format,
        });
      },
    );
  }

  async listApprovedPowerShellScripts(user: User) {
    this.require(user, "servers:diagnostics:read");
    return {
      scripts: APPROVED_POWERSHELL_SCRIPTS.map((script) => approvedPowerShellScriptMetadata(script)),
      integrity: approvedPowerShellCatalogIntegrity,
    };
  }

  async runApprovedPowerShellScript(user: User, serverId: string, input: unknown) {
    this.require(user, "servers:diagnostics:read");
    const parsedInput = approvedPowerShellRunSchema.safeParse(input);
    if (!parsedInput.success) throw new ValidationError(parsedInput.error.issues[0]?.message ?? "Los parámetros del script no son válidos");
    const script = getApprovedPowerShellScript(parsedInput.data.scriptId);
    if (!script) throw new ValidationError("Script aprobado no encontrado");
    const parsedParams = parseApprovedPowerShellParams(script, parsedInput.data.params ?? {});
    if (!parsedParams.success) throw new ValidationError(parsedParams.message);
    return this.connectorInvocation.invoke(
      user,
      serverId,
      approvedPowerShellInvocationPolicy(),
      "powershell.approved",
      { scriptId: script.id, version: script.version, scriptHash: script.scriptHash },
      async (connector, server, credentials) => {
        const response = await connector.runApprovedPowerShell(server, credentials, {
          scriptId: script.id,
          script: script.script,
          scriptHash: script.scriptHash,
          params: parsedParams.params,
        });
        const result = response.result ?? null;
        const serialized = JSON.stringify(result);
        const truncated = Buffer.byteLength(serialized, "utf8") > script.maxOutputBytes;
        return {
          scriptId: script.id,
          version: script.version,
          scriptHash: script.scriptHash,
          signature: script.signature,
          params: parsedParams.params,
          result: truncated ? null : result,
          truncated,
          outputLimitBytes: script.maxOutputBytes,
        };
      },
    );
  }

  async verifyReboot(user: User, serverId: string, input: { since?: string } = {}): Promise<{
    supported: boolean;
    rebooted: boolean | null;
    lastBootAt: string | null;
    since: string | null;
    checkedAt: string;
  }> {
    const parsed = parseDiagnostic(rebootVerificationSchema, input ?? {}, "Los parámetros de verificación de reinicio no son válidos");
    const since = parsed.since ?? null;
    return this.connectorInvocation.invoke(
      user,
      serverId,
      connectorInvocationPresets.inventory,
      "windows.reboot_verification",
      { since },
      async (connector, server, credentials) => {
        const checkedAt = new Date().toISOString();
        if (typeof connector.getWindowsDetails !== "function") {
          return { supported: false, rebooted: null, lastBootAt: null, since, checkedAt };
        }
        const details = await connector.getWindowsDetails(server, credentials);
        const lastBootAt = details.supported ? (details.os?.lastBootAt ?? null) : null;
        let rebooted: boolean | null = null;
        if (details.supported && since && lastBootAt) {
          const bootTime = Date.parse(lastBootAt);
          const sinceTime = Date.parse(since);
          if (!Number.isNaN(bootTime) && !Number.isNaN(sinceTime)) rebooted = bootTime > sinceTime;
        }
        return { supported: details.supported, rebooted, lastBootAt, since, checkedAt };
      },
    );
  }

  async createWebPage(user: User, serverId: string, input: unknown) {
    this.require(user, "servers:write");
    const auditDetails: Record<string, string | number | boolean | null> = {};
    return this.connectorInvocation.invoke(
      user,
      serverId,
      filesInvocationPolicy("servers:write"),
      "files.web_page",
      auditDetails,
      async (connector, server, credentials) => {
        const parsed = parseDiagnostic(webPageCreateSchema, input ?? {}, "Los parámetros de la página web no son válidos");
        if (!isCompleteHtmlDocument(parsed.html)) throw new ValidationError("La página web debe ser un documento HTML completo");
        const directory = resolveAllowedRemotePath(server, parsed.directory, true);
        const separator = server.os === "windows" ? "\\" : "/";
        const joined = `${directory.path}${directory.path.endsWith(separator) ? "" : separator}${parsed.fileName}`;
        const target = resolveAllowedRemotePath(server, joined, false);
        const sameDirectory = server.os === "windows"
          ? directory.path.toLowerCase() === directory.root.toLowerCase()
          : directory.path === directory.root;
        if (!sameDirectory) {
          if (typeof connector.createFolder !== "function") throw new ConnectorError("La creación de carpetas no está disponible");
          await connector.createFolder(server, credentials, { root: target.root, path: directory.path });
        }
        if (typeof connector.writeTextFile !== "function") throw new ConnectorError("La publicación de páginas web no está disponible");
        await connector.writeTextFile(server, credentials, {
          root: target.root,
          path: target.path,
          content: parsed.html,
          overwrite: parsed.overwrite ?? true,
        });
        const bytesWritten = Buffer.byteLength(parsed.html, "utf8");
        auditDetails.directory = directory.path.slice(0, 500);
        auditDetails.fileName = parsed.fileName;
        auditDetails.bytes = bytesWritten;
        return {
          serverId: server.id,
          root: target.root,
          directory: directory.path,
          fileName: parsed.fileName,
          path: target.path,
          bytesWritten,
          deployed: true,
        };
      },
    );
  }

  async listServerFiles(user: User, serverId: string, correlationId?: string): Promise<RemoteFileSummary[]> {
    const auditDetails: Record<string, string | number | boolean | null> = {};
    return this.connectorInvocation.invoke(user, serverId, adminInvocationPolicy("servers:read", false), "files.list", auditDetails, async (connector, server, credentials) => {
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
    return this.connectorInvocation.invoke(user, serverId, adminInvocationPolicy("servers:read", false), "files.download", auditDetails, async (connector, server, credentials) => {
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
    return this.connectorInvocation.invoke(user, serverId, adminInvocationPolicy("servers:write", false), "files.write", auditDetails, async (connector, server, credentials) => {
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
    return this.connectorInvocation.invoke(user, serverId, adminInvocationPolicy("servers:write", false), "files.deploy", auditDetails, async (connector, server, credentials) => {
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
    return this.connectorInvocation.invoke(user, serverId, adminInvocationPolicy("servers:exec", true), "command.execute", {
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
    const parsedName = serviceNameSchema.safeParse(serviceName);
    if (!parsedName.success) throw new ValidationError(parsedName.error.issues[0]?.message ?? "El nombre del servicio no es válido");
    const parsedAction = serviceActionSchema.safeParse(action);
    if (!parsedAction.success) throw new ValidationError(parsedAction.error.issues[0]?.message ?? "La acción no está permitida");
    const pending = await this.repository.createAction({ serverId, serviceName: parsedName.data, action: parsedAction.data, requestedBy: user });
    await this.repository.addAudit(user.id, auditEventType, "action", pending.id, { serverId, serviceName: parsedName.data, action: parsedAction.data });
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
