import { randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { z } from "zod";
import { adminCommandIds, type AdminCommandId, type ConnectorRegistry, type RemoteFileSummary, type ServerAdminConnector, type ServerTerminalConnector, type TerminalHandle } from "../interfaces/server-connector.js";
import type { InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import type { ActionRequest, ConnectionCheck, ServerCredentials, ServerRecord, ServerRegistrationInput, ServiceAction, User } from "../types/domain.js";
import { decryptSecret, encryptSecret } from "../crypto.js";
import { config } from "../config.js";
import { can, canAccessServer, canApproveOwnAction } from "./authorization-service.js";

export class AccessError extends Error {}
export class ValidationError extends Error {}
export class MissingEntityError extends Error {}
export class ConnectorError extends Error {}

const MAX_FILE_BYTES = 1024 * 1024;
const allowedReadFileName = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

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
  return { ...input, name: input.name.trim(), host, tags: (input.tags ?? []).slice(0, 20) };
}

export class InfrastructureService {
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
    });
    if (!updated) throw new MissingEntityError("Servidor no encontrado");
    await this.repository.addAudit(user.id, "server.updated", "server", updated.id, { name: updated.name, host: updated.host });
    return updated;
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
