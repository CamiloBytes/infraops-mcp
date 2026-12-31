import { randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { z } from "zod";
import {
  adminCommandIds,
  allowedLogFiles,
  allowedWindowsEventLogs,
  type AdminCommandId,
  type CertificateInfo,
  type ConnectorRegistry,
  type DiskUsageEntry,
  type FilePermissionInfo,
  type FirewallRuleInfo,
  type FolderUsage,
  type IisInventory,
  type LinuxQuotaInventory,
  type LinuxSecurityInventory,
  type LinuxSharesInventory,
  type LinuxSshConfigInventory,
  type LinuxAppsInventory,
  type LinuxBackupInventory,
  type LinuxRepositoriesInventory,
  type LinuxHardeningInventory,
  type LinuxLogInventory,
  type LinuxNetworkInventory,
  type LinuxStorageInventory,
  type LinuxTlsInventory,
  type LinuxSystemInventory,
  type LinuxWebInventory,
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
import type { ActionRequest, FileChangeRequest, ConnectionCheck, OperationRequest, OperationWindow, ServerCredentials, ServerRecord, ServerRegistrationInput, ServiceAction, User } from "../types/domain.js";
import { decryptSecret, encryptSecret } from "../crypto.js";
import { config } from "../config.js";
import { verifyAuditChain as verifyAuditChainEntries, type AuditVerification } from "../audit-integrity.js";
import { validateNetworkProbe } from "../network-probe.js";
import { OperationEngine } from "../operations/engine.js";
import type { OperationLedger } from "../operations/operation-ledger.js";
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
  assertCompleteHtmlDocument,
  fileRootServerSettings,
  normalizeFileRoots,
  resolveAllowedRemotePath,
  sensitiveFileName,
  type FileRootServerSettings,
} from "./remote-paths.js";
import { WebPublishing } from "./web-publishing.js";
import { buildWebDeployPlan } from "./web-deploy-planner.js";
import { FileChanges, type FileChangeInput } from "./file-changes.js";
import type { RealtimeHub } from "../realtime/hub.js";
import { publishActionEvent } from "../realtime/events.js";
import type { IisPublishTargetsInfo, WebPageResult, WebRootsInfo } from "@infraops/contracts";
import {
  auditSearchSchema,
  diagnosticLogSchema,
  diagnosticPortSchema,
  diagnosticProcessSchema,
  fileDirectorySchema,
  fileSearchSchema,
  inventoryLimitSchema,
  packageQuerySchema,
  pathInputSchema,
  searchLogsSchema,
  serviceActionSchema,
  serviceNameSchema,
  windowsEventExportSchema,
  rebootVerificationSchema,
  approvedPowerShellRunSchema,
  webDeployPlanSchema,
} from "../validation/inputs.js";
import { can, canAccessServer, canApproveOwnAction } from "./authorization-service.js";

export { AccessError, ConnectorError, MissingEntityError, ValidationError } from "./errors.js";
export type { FileRootServerSettings } from "./remote-paths.js";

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

export type { FileChangeInput } from "./file-changes.js";

export interface AuditSearchInput {
  eventType?: string;
  actor?: string;
  targetType?: string;
  targetId?: string;
  from?: string;
  to?: string;
  limit?: number;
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
  private readonly operations: OperationEngine;
  private readonly connectorInvocation: ConnectorInvocation;
  private readonly webPublishing: WebPublishing;
  private readonly fileChanges: FileChanges;

  constructor(
    private readonly repository: InfrastructureRepository,
    private readonly connectors: ConnectorRegistry,
    operationLedger?: OperationLedger,
    private readonly realtime?: RealtimeHub,
  ) {
    this.operations = new OperationEngine(repository, connectors, operationLedger, realtime);
    this.connectorInvocation = new ConnectorInvocation(this.repository, this.connectors);
    this.webPublishing = new WebPublishing(this.connectorInvocation);
    this.fileChanges = new FileChanges(this.repository, this.connectorInvocation, realtime);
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

  async listWebRoots(user: User, serverId: string): Promise<WebRootsInfo> {
    return this.webPublishing.listRoots(user, serverId);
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

  async authorizeRealtimeConnection(userId: string): Promise<{ allowed: true; user: User } | { allowed: false; status: 401 | 403 }> {
    const user = await this.repository.getUserById(userId);
    if (!user || (config.env === "production" && !config.installed && user.provider !== "oidc")) return { allowed: false, status: 401 };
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
    return this.fileChanges.request(user, serverId, "create_folder", input);
  }

  async createSharedFolder(user: User, serverId: string, input: FileChangeInput): Promise<FileChangeRequest> {
    return this.fileChanges.request(user, serverId, "create_shared_folder", input);
  }

  async setPermissions(user: User, serverId: string, input: FileChangeInput): Promise<FileChangeRequest> {
    return this.fileChanges.request(user, serverId, "set_permissions", input);
  }

  async writeTextFile(user: User, serverId: string, input: FileChangeInput): Promise<FileChangeRequest> {
    return this.fileChanges.request(user, serverId, "write_text_file", input);
  }

  async copyPath(user: User, serverId: string, input: FileChangeInput): Promise<FileChangeRequest> {
    return this.fileChanges.request(user, serverId, "copy_path", input);
  }

  async movePath(user: User, serverId: string, input: FileChangeInput): Promise<FileChangeRequest> {
    return this.fileChanges.request(user, serverId, "move_path", input);
  }

  async deletePath(user: User, serverId: string, input: FileChangeInput): Promise<FileChangeRequest> {
    return this.fileChanges.request(user, serverId, "delete_path", input);
  }

  async listFileChanges(user: User): Promise<FileChangeRequest[]> {
    return this.fileChanges.list(user);
  }

  async decideFileChange(user: User, id: string, approve: boolean): Promise<FileChangeRequest> {
    return this.fileChanges.decide(user, id, approve);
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

  async linuxSshConfig(user: User, serverId: string): Promise<LinuxSshConfigInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.ssh_config", {}, (connector, server, credentials) => connector.getLinuxSshConfig(server, credentials));
  }

  async linuxWebInventory(user: User, serverId: string): Promise<LinuxWebInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.web_inventory", {}, (connector, server, credentials) => connector.getLinuxWebInventory(server, credentials));
  }

  async linuxSystemInventory(user: User, serverId: string): Promise<LinuxSystemInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.system_inventory", {}, (connector, server, credentials) => connector.getLinuxSystemInventory(server, credentials));
  }

  async linuxSecurityInventory(user: User, serverId: string): Promise<LinuxSecurityInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.security_inventory", {}, (connector, server, credentials) => connector.getLinuxSecurityInventory(server, credentials));
  }

  async linuxQuotaInventory(user: User, serverId: string): Promise<LinuxQuotaInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.quota_inventory", {}, (connector, server, credentials) => connector.getLinuxQuotaInventory(server, credentials));
  }

  async linuxSharesInventory(user: User, serverId: string): Promise<LinuxSharesInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.shares_inventory", {}, (connector, server, credentials) => connector.getLinuxSharesInventory(server, credentials));
  }

  async linuxStorageInventory(user: User, serverId: string): Promise<LinuxStorageInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.storage_inventory", {}, (connector, server, credentials) => connector.getLinuxStorageInventory(server, credentials));
  }

  async linuxNetworkInventory(user: User, serverId: string): Promise<LinuxNetworkInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.network_inventory", {}, (connector, server, credentials) => connector.getLinuxNetworkInventory(server, credentials));
  }

  async linuxLogInventory(user: User, serverId: string): Promise<LinuxLogInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.log_inventory", {}, (connector, server, credentials) => connector.getLinuxLogInventory(server, credentials));
  }

  async linuxBackupInventory(user: User, serverId: string): Promise<LinuxBackupInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.backup_inventory", {}, (connector, server, credentials) => connector.getLinuxBackupInventory(server, credentials));
  }

  async linuxRepositoriesInventory(user: User, serverId: string): Promise<LinuxRepositoriesInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.repositories_inventory", {}, (connector, server, credentials) => connector.getLinuxRepositoriesInventory(server, credentials));
  }

  async linuxHardeningInventory(user: User, serverId: string): Promise<LinuxHardeningInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.hardening_inventory", {}, (connector, server, credentials) => connector.getLinuxHardeningInventory(server, credentials));
  }

  async linuxAppsInventory(user: User, serverId: string): Promise<LinuxAppsInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.apps_inventory", {}, (connector, server, credentials) => connector.getLinuxAppsInventory(server, credentials));
  }

  async linuxTlsInventory(user: User, serverId: string): Promise<LinuxTlsInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "linux.tls_inventory", {}, (connector, server, credentials) => connector.getLinuxTlsInventory(server, credentials));
  }

  async webDeployPlan(user: User, serverId: string, input: unknown) {
    const parsed = webDeployPlanSchema.parse(input ?? {});
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "web.deploy_plan", {}, async (connector, server, credentials) => {
      if (server.os !== "linux" || server.connector !== "ssh") {
        throw new ValidationError("El plan de despliegue web solo está disponible para servidores Linux/SSH");
      }
      const inventory = await connector.getLinuxWebInventory(server, credentials);
      if (!inventory.supported) throw new ValidationError("El conector no admite inventario de servicios web Linux");
      let documentRootAllowed = false;
      let documentRootReason: string | undefined;
      try {
        resolveAllowedRemotePath(server, parsed.documentRoot, false);
        documentRootAllowed = true;
      } catch (error) {
        documentRootReason = error instanceof Error ? error.message : "La carpeta no está dentro de las raíces permitidas";
      }
      return buildWebDeployPlan({
        serverId: server.id,
        serverName: server.name,
        os: server.os,
        inventory,
        params: parsed,
        documentRootAllowed,
        ...(documentRootReason ? { documentRootReason } : {}),
      });
    });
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
      return connector.getIisInventory(server, credentials);
    });
  }

  async listIisPublishTargets(user: User, serverId: string): Promise<IisPublishTargetsInfo> {
    return this.webPublishing.listIisTargets(user, serverId);
  }

  async createIisWebPage(user: User, serverId: string, input: unknown): Promise<WebPageResult> {
    return this.webPublishing.publishIis(user, serverId, input);
  }

  async windowsDetails(user: User, serverId: string): Promise<WindowsDetails> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.details", {}, async (connector, server, credentials) => {
      return connector.getWindowsDetails(server, credentials);
    });
  }

  async windowsFeatures(user: User, serverId: string): Promise<WindowsFeaturesInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.features", {}, async (connector, server, credentials) => {
      return connector.getWindowsFeatures(server, credentials);
    });
  }

  async windowsVolumes(user: User, serverId: string): Promise<WindowsVolumesInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.volumes", {}, async (connector, server, credentials) => {
      return connector.getWindowsVolumes(server, credentials);
    });
  }

  async windowsHotfixes(user: User, serverId: string): Promise<WindowsHotfixesInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.hotfixes", {}, async (connector, server, credentials) => {
      return connector.getWindowsHotfixes(server, credentials);
    });
  }

  async windowsFirewallPolicy(user: User, serverId: string): Promise<WindowsFirewallPolicy> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.firewall_policy", {}, async (connector, server, credentials) => {
      return connector.getWindowsFirewallPolicy(server, credentials);
    });
  }

  async windowsVss(user: User, serverId: string): Promise<WindowsVssInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.vss", {}, async (connector, server, credentials) => {
      return connector.getWindowsVssInventory(server, credentials);
    });
  }

  async windowsSessions(user: User, serverId: string): Promise<WindowsSessionsInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.sessions", {}, async (connector, server, credentials) => {
      return connector.getWindowsSessions(server, credentials);
    });
  }

  async windowsNetworkProfiles(user: User, serverId: string): Promise<WindowsNetworkProfilesInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.network_profiles", {}, async (connector, server, credentials) => {
      return connector.getWindowsNetworkProfiles(server, credentials);
    });
  }

  async windowsLocalUsers(user: User, serverId: string): Promise<WindowsLocalUsersInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.local_users", {}, async (connector, server, credentials) => {
      return connector.getWindowsLocalUsers(server, credentials);
    });
  }

  async windowsUpdateCompliance(user: User, serverId: string): Promise<WindowsUpdateCompliance> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.update_compliance", {}, async (connector, server, credentials) => {
      return connector.getWindowsUpdateCompliance(server, credentials);
    });
  }

  async windowsDisks(user: User, serverId: string): Promise<WindowsDisksInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.disks", {}, async (connector, server, credentials) => {
      return connector.getWindowsDisksInventory(server, credentials);
    });
  }

  async windowsDiskQuotas(user: User, serverId: string): Promise<WindowsDiskQuotasInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.disk_quotas", {}, async (connector, server, credentials) => {
      return connector.getWindowsDiskQuotasInventory(server, credentials);
    });
  }

  async windowsCertificates(user: User, serverId: string): Promise<WindowsCertificatesInventory> {
    return this.connectorInvocation.invoke(user, serverId, connectorInvocationPresets.inventory, "windows.certificates", {}, async (connector, server, credentials) => {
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
    return this.operations.listOperationCatalog(user);
  }

  async listRunbooks(user: User) {
    return this.operations.listRunbooks(user);
  }

  async getOperationCatalogIntegrity(user: User) {
    return this.operations.getOperationCatalogIntegrity(user);
  }

  async listOperations(user: User): Promise<OperationRequest[]> {
    return this.operations.listOperations(user);
  }

  async getOperation(user: User, id: string): Promise<OperationRequest> {
    return this.operations.getOperation(user, id);
  }

  async listOperationWindows(user: User): Promise<OperationWindow[]> {
    return this.operations.listOperationWindows(user);
  }

  async createOperationWindow(user: User, input: { name: string; kind: string; serverId?: string | null; startsAt: string; endsAt: string }): Promise<OperationWindow> {
    return this.operations.createOperationWindow(user, input);
  }

  async deleteOperationWindow(user: User, id: string): Promise<boolean> {
    return this.operations.deleteOperationWindow(user, id);
  }

  async previewOperation(user: User, input: { operationId: string; serverId: string; params?: Record<string, unknown>; breakGlass?: boolean }) {
    return this.operations.previewOperation(user, input);
  }

  async requestOperation(user: User, input: { operationId: string; serverId: string; params?: Record<string, unknown>; justification: string; ticket: string; breakGlass?: boolean }): Promise<OperationRequest> {
    return this.operations.requestOperation(user, input);
  }

  async approveOperation(user: User, id: string): Promise<OperationRequest> {
    return this.operations.approveOperation(user, id);
  }

  async cancelOperation(user: User, id: string): Promise<OperationRequest> {
    return this.operations.cancelOperation(user, id);
  }

  async retryOperation(user: User, id: string): Promise<OperationRequest> {
    return this.operations.retryOperation(user, id);
  }

  async rejectOperation(user: User, id: string): Promise<OperationRequest> {
    return this.operations.rejectOperation(user, id);
  }

  async processNextQueuedOperation(workerId: string, now = new Date()): Promise<boolean> {
    return this.operations.processNextQueuedOperation(workerId, now);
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
        let supported = false;
        let lastBootAt: string | null = null;
        if (server.os === "linux") {
          const inventory = await connector.getLinuxSystemInventory(server, credentials);
          supported = inventory.supported;
          lastBootAt = inventory.supported ? inventory.system.bootTime : null;
        } else {
          const details = await connector.getWindowsDetails(server, credentials);
          supported = details.supported;
          lastBootAt = details.supported ? (details.os?.lastBootAt ?? null) : null;
        }
        let rebooted: boolean | null = null;
        if (supported && since && lastBootAt) {
          const bootTime = Date.parse(lastBootAt);
          const sinceTime = Date.parse(since);
          if (!Number.isNaN(bootTime) && !Number.isNaN(sinceTime)) rebooted = bootTime > sinceTime;
        }
        return { supported, rebooted, lastBootAt, since, checkedAt };
      },
    );
  }

  async createWebPage(user: User, serverId: string, input: unknown): Promise<WebPageResult> {
    return this.webPublishing.publishPath(user, serverId, input);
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
      assertCompleteHtmlDocument(content, "El despliegue requiere un documento HTML completo");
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
    if (this.realtime) publishActionEvent(this.realtime, auditEventType, pending, user.id);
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
    if (this.realtime && result) publishActionEvent(this.realtime, "action.approved", result, user.id);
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
    if (this.realtime) publishActionEvent(this.realtime, "action.rejected", rejected, user.id);
    return rejected;
  }
}
