import { posix as posixPath, win32 as win32Path } from "node:path";
import { parseFileRoots, type OsType, type PublicServer } from "@infraops/contracts";
import type { ServerRecord } from "../types/domain.js";
import { ValidationError } from "./errors.js";

export const DEFAULT_FILE_ROOTS: Record<OsType, string[]> = {
  linux: ["/var/www", "/srv", "/opt", "/etc/nginx"],
  windows: ["C:\\inetpub", "C:\\Shares"],
};

export const sensitiveFileName = /^(?:\.env(?:\..+)?|id_(?:rsa|dsa|ecdsa|ed25519)|\.pgpass|\.netrc|.+\.(?:pem|key|p12|pfx|kdbx|jks|keystore))$/i;

export interface FileRootServerSettings {
  id: string;
  name: string;
  host: string;
  os: OsType;
  connector: "ssh" | "winrm";
  fileRoots: string[];
  effectiveFileRoots: string[];
  defaultFileRoots: string[];
  usesDefaults: boolean;
}

export function effectiveFileRoots(server: { os: OsType; fileRoots?: string[] }): string[] {
  return server.fileRoots?.length ? server.fileRoots : DEFAULT_FILE_ROOTS[server.os];
}

export function fileRootServerSettings(server: Pick<PublicServer, "id" | "name" | "host" | "os" | "connector" | "fileRoots">): FileRootServerSettings {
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

export function normalizeRemotePath(os: OsType, rawPath: string): string {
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

export function resolveAllowedRemotePath(server: Pick<ServerRecord, "os" | "fileRoots">, rawPath: string, allowRoot: boolean): { root: string; path: string } {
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

export function normalizeFileRoots(value: unknown, os: OsType): string[] {
  const parsed = parseFileRoots(value, os);
  if (!parsed.ok) throw new ValidationError(parsed.message);
  return parsed.roots;
}

export function isCompleteHtmlDocument(content: string): boolean {
  return /<!doctype\s+html/i.test(content) && /<html(?:\s|>)/i.test(content) && /<\/html\s*>/i.test(content);
}

export function assertCompleteHtmlDocument(content: string, message = "La página web debe ser un documento HTML completo"): void {
  if (!isCompleteHtmlDocument(content)) throw new ValidationError(message);
}
