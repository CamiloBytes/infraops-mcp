import { z } from "zod";
import type { FileChangeOperation, FileChangeRequest, ServerCredentials, ServerRecord, User } from "../types/domain.js";
import type { InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import type { CapabilityConnector, FileOperationResult } from "../interfaces/server-connector.js";
import { fileChangeSchema } from "../validation/inputs.js";
import { can } from "./authorization-service.js";
import type { ConnectorInvocation } from "./connector-invocation.js";
import { AccessError, ConnectorError, MissingEntityError, ValidationError } from "./errors.js";
import { normalizeRemotePath, resolveAllowedRemotePath } from "./remote-paths.js";
import type { RealtimeHub } from "../realtime/hub.js";
import { publishFileChangeEvent } from "../realtime/events.js";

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

export type FileChangePermission = "servers:files:write" | "servers:shares:manage";

interface FileChangeContext {
  connector: CapabilityConnector<"files">;
  server: ServerRecord;
  credentials: ServerCredentials;
  params: Record<string, unknown>;
}

interface FileChangeDefinition {
  id: FileChangeOperation;
  permission: FileChangePermission;
  validate: (server: ServerRecord, input: unknown) => Record<string, unknown>;
  execute: (context: FileChangeContext) => Promise<FileOperationResult>;
}

function parseSchema(value: unknown): z.infer<typeof fileChangeSchema> {
  const result = fileChangeSchema.safeParse(value ?? {});
  if (!result.success) throw new ValidationError(result.error.issues[0]?.message || "Los parámetros de la operación no son válidos");
  return result.data;
}

function basePath(server: ServerRecord, parsed: z.infer<typeof fileChangeSchema>) {
  return resolveAllowedRemotePath(server, parsed.path, false);
}

export const fileChangePermission = (operation: FileChangeOperation): FileChangePermission =>
  operation === "create_folder" || operation === "write_text_file" || operation === "copy_path" || operation === "move_path" || operation === "delete_path"
    ? "servers:files:write"
    : "servers:shares:manage";

function hasAny(parsed: z.infer<typeof fileChangeSchema>, fields: readonly string[]): boolean {
  const record = parsed as unknown as Record<string, unknown>;
  return fields.some((field) => record[field] !== undefined);
}

const transferFields = ["destination", "content", "overwrite"] as const;
const sharePermissionFields = ["shareName", "owner", "group", "mode", "principal", "access", "acl", "recursive"] as const;

const definitions: Record<FileChangeOperation, FileChangeDefinition> = {
  create_folder: {
    id: "create_folder",
    permission: fileChangePermission("create_folder"),
    validate(server, input) {
      const parsed = parseSchema(input);
      const resolved = basePath(server, parsed);
      if (hasAny(parsed, [...sharePermissionFields, ...transferFields])) throw new ValidationError("create_folder solo acepta path");
      return { root: resolved.root, path: resolved.path };
    },
    async execute({ connector, server, credentials, params }) {
      return connector.createFolder(server, credentials, { root: String(params.root), path: String(params.path) });
    },
  },
  write_text_file: {
    id: "write_text_file",
    permission: fileChangePermission("write_text_file"),
    validate(server, input) {
      const parsed = parseSchema(input);
      const resolved = basePath(server, parsed);
      if (hasAny(parsed, [...sharePermissionFields, "destination"])) throw new ValidationError("write_text_file solo acepta path, content y overwrite");
      if (parsed.content === undefined) throw new ValidationError("Indica el contenido de texto a escribir");
      return { root: resolved.root, path: resolved.path, content: parsed.content, overwrite: parsed.overwrite === true };
    },
    async execute({ connector, server, credentials, params }) {
      return connector.writeTextFile(server, credentials, {
        root: String(params.root),
        path: String(params.path),
        content: String(params.content),
        overwrite: params.overwrite === true,
      });
    },
  },
  copy_path: {
    id: "copy_path",
    permission: fileChangePermission("copy_path"),
    validate: validateTransfer("copy_path"),
    async execute({ connector, server, credentials, params }) {
      return connector.copyPath(server, credentials, {
        root: String(params.root),
        path: String(params.path),
        destination: String(params.destination),
        overwrite: params.overwrite === true,
      });
    },
  },
  move_path: {
    id: "move_path",
    permission: fileChangePermission("move_path"),
    validate: validateTransfer("move_path"),
    async execute({ connector, server, credentials, params }) {
      return connector.movePath(server, credentials, {
        root: String(params.root),
        path: String(params.path),
        destination: String(params.destination),
        overwrite: params.overwrite === true,
      });
    },
  },
  delete_path: {
    id: "delete_path",
    permission: fileChangePermission("delete_path"),
    validate(server, input) {
      const parsed = parseSchema(input);
      const resolved = basePath(server, parsed);
      if (hasAny(parsed, [...sharePermissionFields.filter((field) => field !== "recursive"), ...transferFields])) {
        throw new ValidationError("delete_path solo acepta path y recursive");
      }
      return { root: resolved.root, path: resolved.path, recursive: parsed.recursive === true };
    },
    async execute({ connector, server, credentials, params }) {
      return connector.deletePath(server, credentials, {
        root: String(params.root),
        path: String(params.path),
        recursive: params.recursive === true,
      });
    },
  },
  create_shared_folder: {
    id: "create_shared_folder",
    permission: fileChangePermission("create_shared_folder"),
    validate(server, input) {
      const parsed = parseSchema(input);
      const resolved = basePath(server, parsed);
      if (hasAny(parsed, transferFields)) throw new ValidationError("La carpeta compartida no acepta destination, content ni overwrite");
      if (server.os === "linux") {
        if (hasAny(parsed, ["shareName", "principal", "access", "acl", "recursive"])) {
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
      if (hasAny(parsed, ["mode", "owner", "group", "acl", "recursive"])) {
        throw new ValidationError("mode, owner, group, acl y recursive solo aplican a Linux");
      }
      if (!parsed.shareName || !parsed.principal) throw new ValidationError("En Windows indica shareName y principal para crear la carpeta compartida");
      return { root: resolved.root, path: resolved.path, shareName: parsed.shareName, principal: parsed.principal, access: parsed.access ?? "read" };
    },
    async execute({ connector, server, credentials, params }) {
      return connector.createSharedFolder(server, credentials, {
        root: String(params.root),
        path: String(params.path),
        ...(typeof params.shareName === "string" ? { shareName: params.shareName } : {}),
        ...(typeof params.owner === "string" ? { owner: params.owner } : {}),
        ...(typeof params.group === "string" ? { group: params.group } : {}),
        ...(typeof params.mode === "string" ? { mode: params.mode } : {}),
        ...(typeof params.principal === "string" ? { principal: params.principal } : {}),
        ...(params.access === "read" || params.access === "modify" || params.access === "full" ? { access: params.access } : {}),
      });
    },
  },
  set_permissions: {
    id: "set_permissions",
    permission: fileChangePermission("set_permissions"),
    validate(server, input) {
      const parsed = parseSchema(input);
      const resolved = basePath(server, parsed);
      if (hasAny(parsed, transferFields)) throw new ValidationError("El cambio de permisos no acepta destination, content ni overwrite");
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
    },
    async execute({ connector, server, credentials, params }) {
      return connector.setPermissions(server, credentials, {
        root: String(params.root),
        path: String(params.path),
        ...(typeof params.mode === "string" ? { mode: params.mode } : {}),
        ...(typeof params.owner === "string" ? { owner: params.owner } : {}),
        ...(typeof params.group === "string" ? { group: params.group } : {}),
        ...(Array.isArray(params.acl) ? { acl: params.acl as Array<{ principal: string; rights: "read" | "modify" | "full"; access: "allow" | "deny" }> } : {}),
        recursive: params.recursive === true,
      });
    },
  },
};

function validateTransfer(operation: "copy_path" | "move_path") {
  return (server: ServerRecord, input: unknown): Record<string, unknown> => {
    const parsed = parseSchema(input);
    const resolved = basePath(server, parsed);
    if (hasAny(parsed, [...sharePermissionFields, "content"])) {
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
    return { root: resolved.root, path: resolved.path, destination, overwrite: parsed.overwrite === true };
  };
}

export class FileChanges {
  private readonly invocation: ConnectorInvocation;

  constructor(
    private readonly repository: InfrastructureRepository,
    private readonly connectorInvocation: ConnectorInvocation,
    private readonly realtime?: RealtimeHub,
  ) {
    this.invocation = connectorInvocation;
  }

  static validate(server: ServerRecord, operation: FileChangeOperation, input: unknown): Record<string, unknown> {
    return definitions[operation].validate(server, input);
  }

  async request(user: User, serverId: string, operation: FileChangeOperation, input: FileChangeInput): Promise<FileChangeRequest> {
    const definition = definitions[operation];
    try {
      const server = await this.invocation.authorizeServer(user, serverId, definition.permission);
      const params = definition.validate(server, input);
      const request = await this.repository.createFileChange({ serverId, operation, params, requestedBy: user });
      await this.repository.addAudit(user.id, "file.change.requested", "file-change", request.id, {
        operation, serverId, path: String(params.path ?? "").slice(0, 500),
      });
      if (this.realtime) publishFileChangeEvent(this.realtime, "file_change.requested", request, user.id);
      return request;
    } catch (error) {
      const denied = error instanceof AccessError || error instanceof ValidationError || error instanceof MissingEntityError;
      if (denied) {
        await this.repository.addAudit(user.id, "file.change.denied", "server", serverId.slice(0, 128), { operation, outcome: "denied" });
      }
      throw error;
    }
  }

  async decide(user: User, id: string, approve: boolean): Promise<FileChangeRequest> {
    if (!z.uuid().safeParse(id).success) throw new ValidationError("Identificador de solicitud no válido");
    const current = await this.repository.getFileChange(id, { allowedServerIds: user.allowedServerIds });
    if (!current) throw new MissingEntityError("Solicitud no encontrada");
    if (current.status !== "pending") throw new MissingEntityError("La solicitud ya fue revisada");
    const definition = definitions[current.operation];
    if (!can(user, definition.permission)) throw new AccessError("No tienes permiso para revisar esta solicitud");
    if (current.requestedBy === user.id) throw new AccessError("Otra persona debe revisar tu solicitud");
    const decided = await this.repository.decideFileChange(id, { id: user.id, allowedServerIds: user.allowedServerIds }, approve ? "approved" : "rejected");
    if (!decided) throw new MissingEntityError("La solicitud ya fue revisada");
    if (!approve) {
      await this.repository.addAudit(user.id, "file.change.rejected", "file-change", id, { operation: current.operation, serverId: current.serverId });
      if (this.realtime) publishFileChangeEvent(this.realtime, "file_change.rejected", decided, user.id);
      return decided;
    }
    await this.repository.addAudit(user.id, "file.change.approved", "file-change", id, { operation: current.operation, serverId: current.serverId });
    if (this.realtime) publishFileChangeEvent(this.realtime, "file_change.approved", decided, user.id);
    try {
      const result = await this.execute(user, decided, definition);
      const updated = await this.repository.getFileChange(id, { allowedServerIds: user.allowedServerIds });
      const finished = updated ?? { ...decided, status: "succeeded", finishedAt: new Date().toISOString(), result: result.summary };
      if (this.realtime) publishFileChangeEvent(this.realtime, "file_change.succeeded", finished, user.id);
      return finished;
    } catch {
      const failed = await this.repository.getFileChange(id, { allowedServerIds: user.allowedServerIds });
      const finished = failed ?? { ...decided, status: "failed", finishedAt: new Date().toISOString(), result: "No se pudo completar la operación" };
      if (this.realtime) publishFileChangeEvent(this.realtime, "file_change.failed", finished, user.id);
      return finished;
    }
  }

  async list(user: User): Promise<FileChangeRequest[]> {
    const canApproveAny = can(user, "servers:files:write") || can(user, "servers:shares:manage");
    return this.repository.listFileChanges({
      allowedServerIds: user.allowedServerIds,
      ...(canApproveAny ? {} : { requestedBy: user.id }),
    });
  }

  private async execute(user: User, request: FileChangeRequest, definition: FileChangeDefinition): Promise<FileOperationResult> {
    const operation = request.operation;
    const startedAt = Date.now();
    let server: ServerRecord | undefined;
    let pathForAudit = "";
    try {
      const files = await this.invocation.resolve(user, request.serverId, {
        permission: definition.permission,
        capability: "files",
        capabilityMessage: "El conector no admite operaciones de archivos",
      });
      server = files.server;
      const stored = JSON.parse(request.paramsJson) as Record<string, unknown>;
      delete stored.root;
      const params = definition.validate(server, stored);
      pathForAudit = String(params.path ?? "").slice(0, 500);
      const result = await definition.execute({
        connector: files.connector,
        server,
        credentials: files.credentials,
        params,
      });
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
}
