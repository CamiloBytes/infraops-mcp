import type { z } from "zod";
import {
  buildWebPageDestination,
  type IisPublishExcludedTarget,
  type IisPublishTarget,
  type IisPublishTargetsInfo,
  type WebPageResult,
  type WebRootsInfo,
} from "@infraops/contracts";
import { iisWebPageCreateSchema, webPageCreateSchema } from "../validation/inputs.js";
import type { User } from "../types/domain.js";
import { can } from "./authorization-service.js";
import {
  connectorInvocationPresets,
  filesInvocationPolicy,
  type ConnectorInvocation,
} from "./connector-invocation.js";
import { AccessError, ValidationError } from "./errors.js";
import {
  assertCompleteHtmlDocument,
  DEFAULT_FILE_ROOTS,
  effectiveFileRoots,
  resolveAllowedRemotePath,
} from "./remote-paths.js";

function parseInput<T>(schema: z.ZodType<T>, value: unknown, fallback: string): T {
  const result = schema.safeParse(value);
  if (!result.success) throw new ValidationError(result.error.issues[0]?.message || fallback);
  return result.data;
}

function normalizeIisPath(value: string): string {
  const trimmed = value.trim();
  if (trimmed === "/" || trimmed === "") return "/";
  const withLeading = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  const withoutTrailing = withLeading.replace(/\/+$/, "");
  return withoutTrailing || "/";
}

function requireWrite(user: User): void {
  if (!can(user, "servers:write")) throw new AccessError("No tienes permiso para esta operación");
}

/**
 * Deep module de publicación web: concentra la unión y validación de rutas,
 * la resolución de destinos IIS, la escritura por la capability `files` y la
 * auditoría `files.web_page*` en una sola interface. `InfrastructureService`
 * y sus callers MCP/REST delegan aquí.
 */
export class WebPublishing {
  constructor(private readonly connectorInvocation: ConnectorInvocation) {}

  async listRoots(user: User, serverId: string): Promise<WebRootsInfo> {
    const server = await this.connectorInvocation.authorizeServer(user, serverId, "servers:files:read");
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

  async listIisTargets(user: User, serverId: string): Promise<IisPublishTargetsInfo> {
    return this.connectorInvocation.invoke(
      user,
      serverId,
      connectorInvocationPresets.inventory,
      "iis.publish_targets",
      {},
      async (connector, server, credentials) => {
        if (server.os !== "windows") {
          return { supported: false, serverId: server.id, targets: [], excluded: [] };
        }
        const inventory = await connector.getIisInventory(server, credentials);
        if (!inventory.supported) return { supported: false, serverId: server.id, targets: [], excluded: [] };
        const allowedPath = (physicalPath: string | null): string | null => {
          if (!physicalPath) return null;
          try {
            return resolveAllowedRemotePath(server, physicalPath, true).path;
          } catch {
            return null;
          }
        };
        const targets: IisPublishTarget[] = [];
        const excluded: IisPublishExcludedTarget[] = [];
        const rejectReason = (physicalPath: string | null) =>
          physicalPath ? "physicalPath fuera de las rutas permitidas" : "sin physicalPath";
        for (const site of inventory.sites) {
          const normalized = allowedPath(site.physicalPath);
          if (normalized) {
            targets.push({ kind: "site", siteName: site.name, targetPath: "/", physicalPath: normalized, state: site.state, applicationPool: null });
          } else {
            excluded.push({ kind: "site", siteName: site.name, targetPath: "/", physicalPath: site.physicalPath, reason: rejectReason(site.physicalPath) });
          }
        }
        const siteStates = new Map(inventory.sites.map((site) => [site.name.toLowerCase(), site.state]));
        for (const application of inventory.applications) {
          const targetPath = normalizeIisPath(application.path);
          const normalized = allowedPath(application.physicalPath);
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
            excluded.push({ kind: "application", siteName: application.siteName, targetPath, physicalPath: application.physicalPath, reason: rejectReason(application.physicalPath) });
          }
        }
        for (const virtualDirectory of inventory.virtualDirectories) {
          const targetPath = normalizeIisPath(virtualDirectory.path);
          const normalized = allowedPath(virtualDirectory.physicalPath);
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
            excluded.push({ kind: "virtual_directory", siteName: virtualDirectory.siteName, targetPath, physicalPath: virtualDirectory.physicalPath, reason: rejectReason(virtualDirectory.physicalPath) });
          }
        }
        return { supported: true, serverId: server.id, targets, excluded };
      },
    );
  }

  async publishPath(user: User, serverId: string, input: unknown): Promise<WebPageResult> {
    const auditDetails: Record<string, string | number | boolean | null> = {};
    return this.connectorInvocation.invoke(
      user,
      serverId,
      filesInvocationPolicy("servers:write"),
      "files.web_page",
      auditDetails,
      async (connector, server, credentials) => {
        const parsed = parseInput(webPageCreateSchema, input ?? {}, "Los parámetros de la página web no son válidos");
        assertCompleteHtmlDocument(parsed.html);
        const directory = resolveAllowedRemotePath(server, parsed.directory, true);
        const targetPath = buildWebPageDestination({
          os: server.os,
          basePath: directory.path,
          fileName: parsed.fileName,
        }).path;
        const target = resolveAllowedRemotePath(server, targetPath, false);
        const sameDirectory = server.os === "windows"
          ? directory.path.toLowerCase() === directory.root.toLowerCase()
          : directory.path === directory.root;
        if (!sameDirectory) {
          await connector.createFolder(server, credentials, { root: target.root, path: directory.path });
        }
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

  async publishIis(user: User, serverId: string, input: unknown): Promise<WebPageResult> {
    requireWrite(user);
    const parsed = parseInput(iisWebPageCreateSchema, input ?? {}, "Los parámetros de la página web IIS no son válidos");
    assertCompleteHtmlDocument(parsed.html);
    const targetPath = normalizeIisPath(parsed.targetPath);
    const target = await this.connectorInvocation.invoke(
      user,
      serverId,
      connectorInvocationPresets.inventory,
      "iis.publish_target",
      { siteName: parsed.siteName, targetPath },
      async (connector, server, credentials) => {
        if (server.os !== "windows") {
          throw new ValidationError("IIS solo está disponible en servidores Windows con WinRM");
        }
        const inventory = await connector.getIisInventory(server, credentials);
        if (!inventory.supported) throw new ValidationError("IIS no está instalado o no está disponible en el servidor");
        const site = inventory.sites.find((item) => item.name.toLowerCase() === parsed.siteName.toLowerCase());
        if (!site) throw new ValidationError("Sitio IIS no encontrado");
        if (targetPath === "/") {
          if (!site.physicalPath) throw new ValidationError("El sitio IIS no tiene ruta física");
          return {
            kind: "site" as const,
            siteName: site.name,
            targetPath: "/",
            physicalPath: resolveAllowedRemotePath(server, site.physicalPath, true).path,
            state: site.state,
            applicationPool: null,
          };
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
      },
    );
    const auditDetails: Record<string, string | number | boolean | null> = {
      siteName: target.siteName,
      targetPath: target.targetPath,
      kind: target.kind,
      fileName: parsed.fileName,
    };
    return this.connectorInvocation.invoke(
      user,
      serverId,
      filesInvocationPolicy("servers:write"),
      "files.web_page_iis",
      auditDetails,
      async (connector, server, credentials) => {
        const computed = buildWebPageDestination({
          os: "windows",
          basePath: target.physicalPath,
          subfolder: parsed.subfolder,
          fileName: parsed.fileName,
        });
        if (computed.subfolderError) throw new ValidationError(computed.subfolderError);
        const directory = resolveAllowedRemotePath(server, computed.directory, true);
        const filePath = resolveAllowedRemotePath(server, computed.path, false);
        const sameDirectory = directory.path.toLowerCase() === directory.root.toLowerCase();
        if (!sameDirectory) {
          await connector.createFolder(server, credentials, { root: filePath.root, path: directory.path });
        }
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
      },
    );
  }
}

