import { allowedLogFiles, allowedWindowsEventLogs } from "../interfaces/server-connector.js";
import { validateLogFilters } from "./operations-parsers.js";
import { validateSearchLimits, validateSearchPattern } from "./operations-parsers.js";
import type {
  DiskUsageEntry,
  ListeningPort,
  LogSearchQuery,
  LogTail,
  LogTailQuery,
  NetworkInfo,
  PortProcessInfo,
  ProcessInfo,
  ProcessQuery,
  SystemAccounts,
  SystemInfo,
} from "../interfaces/server-connector.js";

export const DEFAULT_PROCESS_LIMIT = 25;
export const MAX_PROCESS_LIMIT = 100;
export const DEFAULT_LOG_LINES = 50;
export const MAX_LOG_LINES = 200;
const MAX_LOG_LINE_LENGTH = 1000;
const serviceUnitPattern = /^[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,127}$/;

export interface NormalizedProcessQuery {
  limit: number;
  sortBy: "cpu" | "memory";
  filter: string;
}

function round1(value: number): number {
  return Math.round(value * 10) / 10;
}

function splitSections(raw: string): Map<string, string[]> {
  const sections = new Map<string, string[]>();
  let current: string | null = null;
  for (const line of raw.split(/\r?\n/)) {
    const marker = /^--INFRAOPS-([A-Z]+)--$/.exec(line.trim());
    const name = marker?.[1];
    if (name) {
      current = name;
      sections.set(name, []);
      continue;
    }
    if (current) sections.get(current)?.push(line);
  }
  return sections;
}

function firstNonEmpty(lines: string[] | undefined): string | null {
  for (const line of lines ?? []) {
    const trimmed = line.trim();
    if (trimmed) return trimmed;
  }
  return null;
}

function splitLocalEndpoint(value: string): { address: string; port: number } | null {
  const separator = value.lastIndexOf(":");
  if (separator <= 0) return null;
  const port = Number(value.slice(separator + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  let address = value.slice(0, separator);
  if (address.startsWith("[") && address.endsWith("]")) address = address.slice(1, -1);
  const zoneIndex = address.indexOf("%");
  if (zoneIndex >= 0) address = address.slice(0, zoneIndex);
  return { address: address || "*", port };
}

export function validatePort(port: unknown): number {
  if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("El puerto debe ser un número entero entre 1 y 65535");
  }
  return port;
}

export function normalizeProcessQuery(query: ProcessQuery = {}): NormalizedProcessQuery {
  const limit = query.limit ?? DEFAULT_PROCESS_LIMIT;
  if (!Number.isInteger(limit) || limit < 1 || limit > MAX_PROCESS_LIMIT) {
    throw new Error(`El límite de procesos debe ser un entero entre 1 y ${MAX_PROCESS_LIMIT}`);
  }
  const sortBy = query.sortBy ?? "cpu";
  if (sortBy !== "cpu" && sortBy !== "memory") {
    throw new Error("El criterio de orden de procesos debe ser cpu o memory");
  }
  const filter = (query.filter ?? "").trim();
  if (filter.length > 100 || /[\u0000-\u001f\u007f]/.test(filter)) {
    throw new Error("El filtro de procesos no es válido");
  }
  return { limit, sortBy, filter };
}

export function normalizeLogQuery(query: LogTailQuery): LogTailQuery & { lines: number } {
  const lines = query.lines ?? DEFAULT_LOG_LINES;
  if (!Number.isInteger(lines) || lines < 1 || lines > MAX_LOG_LINES) {
    throw new Error(`El número de líneas debe ser un entero entre 1 y ${MAX_LOG_LINES}`);
  }
  validateLogFilters(query.level, query.since);
  if (query.kind === "file" && (query.level !== undefined || query.since !== undefined)) {
    throw new Error("Los filtros level y since solo están disponibles para unit o logName");
  }
  const filter = {
    ...(query.level !== undefined ? { level: query.level } : {}),
    ...(query.since !== undefined ? { since: query.since } : {}),
  };
  if (query.kind === "unit") {
    if (!serviceUnitPattern.test(query.value)) throw new Error("La unidad de servicio no es válida");
    return { kind: "unit", value: query.value, lines, ...filter };
  }
  if (query.kind === "file") {
    if (!(allowedLogFiles as readonly string[]).includes(query.value)) {
      throw new Error("El archivo de log no está en la lista permitida");
    }
    return { kind: "file", value: query.value, lines };
  }
  if (query.kind === "eventlog") {
    const canonical = allowedWindowsEventLogs.find((name) => name.toLowerCase() === query.value.toLowerCase());
    if (!canonical) throw new Error("El registro de eventos no está en la lista permitida");
    return { kind: "eventlog", value: canonical, lines, ...filter };
  }
  throw new Error("El origen de log no es válido");
}

export type NormalizedLogSearchQuery = LogSearchQuery & { lines: number; maxMatches: number; pattern: string };

export function normalizeSearchQuery(query: LogSearchQuery): NormalizedLogSearchQuery {
  validateLogFilters(query.level, query.since);
  const pattern = validateSearchPattern(query.pattern);
  const limits = validateSearchLimits(query.lines, query.maxMatches);
  const filter = {
    ...(query.level !== undefined ? { level: query.level } : {}),
    ...(query.since !== undefined ? { since: query.since } : {}),
  };
  if (query.kind === "unit") {
    if (!serviceUnitPattern.test(query.value)) throw new Error("La unidad de servicio no es válida");
    return { kind: "unit", value: query.value, lines: limits.lines, maxMatches: limits.maxMatches, pattern, ...filter };
  }
  if (query.kind === "file") {
    if (query.level !== undefined || query.since !== undefined) throw new Error("Los filtros level y since solo están disponibles para unit o logName");
    if (!(allowedLogFiles as readonly string[]).includes(query.value)) {
      throw new Error("El archivo de log no está en la lista permitida");
    }
    return { kind: "file", value: query.value, lines: limits.lines, maxMatches: limits.maxMatches, pattern };
  }
  if (query.kind === "eventlog") {
    const canonical = allowedWindowsEventLogs.find((name) => name.toLowerCase() === query.value.toLowerCase());
    if (!canonical) throw new Error("El registro de eventos no está en la lista permitida");
    return { kind: "eventlog", value: canonical, lines: limits.lines, maxMatches: limits.maxMatches, pattern, ...filter };
  }
  throw new Error("El origen de log no es válido");
}

function clampLogLine(line: string): string {
  return line.length > MAX_LOG_LINE_LENGTH ? `${line.slice(0, MAX_LOG_LINE_LENGTH)}…` : line;
}

function trimTrailingEmptyLines(lines: string[]): string[] {
  const result = [...lines];
  while (result.length > 0 && result[result.length - 1] === "") result.pop();
  return result;
}

export function parseLogTail(raw: string, source: string, maxLines: number): LogTail {
  const lines = trimTrailingEmptyLines(raw.split(/\r?\n/).map(clampLogLine));
  return { source, lines: lines.slice(-maxLines) };
}

export function normalizeLogTail(raw: unknown, fallbackSource: string, maxLines: number): LogTail {
  const data = asRecord(raw);
  const source = nullableText(data.source) ?? fallbackSource;
  const lines = asArray(data.lines)
    .flatMap((item) => {
      const line = nullableText(item);
      return line === null ? [] : [clampLogLine(line)];
    })
    .slice(-maxLines);
  return { source, lines };
}

export function applyProcessQuery(processes: ProcessInfo[], query: NormalizedProcessQuery): ProcessInfo[] {
  const term = query.filter.toLowerCase();
  const filtered = term
    ? processes.filter((process) => `${process.name} ${process.command ?? ""} ${process.user ?? ""}`.toLowerCase().includes(term))
    : processes;
  const sorted = [...filtered].sort((left, right) => {
    if (query.sortBy === "memory") {
      const difference = (right.memoryMb ?? -1) - (left.memoryMb ?? -1);
      return difference !== 0 ? difference : (right.memoryPercent ?? -1) - (left.memoryPercent ?? -1);
    }
    const difference = (right.cpuPercent ?? -1) - (left.cpuPercent ?? -1);
    return difference !== 0 ? difference : (right.memoryMb ?? -1) - (left.memoryMb ?? -1);
  });
  return sorted.slice(0, query.limit);
}

export function parseSystemInfo(raw: string): SystemInfo {
  const sections = splitSections(raw);
  const cpuText = firstNonEmpty(sections.get("CPUS"));
  const cpuCount = cpuText && /^\d+$/.test(cpuText) ? Number(cpuText) : null;
  return {
    hostname: firstNonEmpty(sections.get("HOST")) ?? "Desconocido",
    os: firstNonEmpty(sections.get("OS")) ?? "Linux",
    kernel: firstNonEmpty(sections.get("KERNEL")) ?? "No disponible",
    architecture: firstNonEmpty(sections.get("ARCH")) ?? "No disponible",
    uptime: firstNonEmpty(sections.get("UPTIME")) ?? "No disponible",
    loadAverage: firstNonEmpty(sections.get("LOAD")) ?? "No disponible",
    cpuCount,
    memory: firstNonEmpty(sections.get("MEMORY")) ?? "No disponible",
  };
}

export function parseListeningPorts(raw: string): ListeningPort[] {
  const ports: ListeningPort[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("State")) continue;
    const columns = trimmed.split(/\s+/);
    if (columns.length < 5) continue;
    const local = columns[3];
    if (!local) continue;
    const endpoint = splitLocalEndpoint(local);
    if (!endpoint) continue;
    const processMatch = /users:\(\("([^"]+)",pid=(\d+)/.exec(columns.slice(5).join(" "));
    ports.push({
      protocol: "tcp",
      address: endpoint.address,
      port: endpoint.port,
      process: processMatch?.[1] ?? null,
      pid: processMatch?.[2] ? Number(processMatch[2]) : null,
    });
    if (ports.length >= 200) break;
  }
  return ports;
}

export function parseProcessDetail(raw: string): { user: string | null; command: string | null; workingDirectory: string | null } {
  const [processPart = "", cwdPart = ""] = raw.split("--INFRAOPS-CWD--");
  const line = firstNonEmpty(processPart.split(/\r?\n/));
  let user: string | null = null;
  let command: string | null = null;
  if (line) {
    const match = /^(\S+)\s+(.*)$/.exec(line);
    if (match) {
      user = match[1] ?? null;
      command = match[2]?.trim() || null;
    } else {
      command = line;
    }
  }
  return { user, command, workingDirectory: firstNonEmpty(cwdPart.split(/\r?\n/)) };
}

export function parseProcessList(raw: string): ProcessInfo[] {
  const processes: ProcessInfo[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const match = /^(\S+)\s+(\d+)\s+([\d.,]+)\s+([\d.,]+)\s+(\d+)\s+(\S+)(?:\s+(.*))?$/.exec(trimmed);
    if (!match) continue;
    const user = match[1];
    const pidText = match[2];
    const cpuText = match[3];
    const memoryPercentText = match[4];
    const rssText = match[5];
    const name = match[6];
    if (!user || !pidText || !cpuText || !memoryPercentText || !rssText || !name) continue;
    const cpu = Number(cpuText.replace(",", "."));
    const memoryPercent = Number(memoryPercentText.replace(",", "."));
    processes.push({
      user,
      pid: Number(pidText),
      cpuPercent: round1(Number.isFinite(cpu) ? cpu : 0),
      memoryPercent: round1(Number.isFinite(memoryPercent) ? memoryPercent : 0),
      memoryMb: round1(Number(rssText) / 1024),
      name,
      command: match[7]?.trim() || name,
    });
    if (processes.length >= 200) break;
  }
  return processes;
}

export function parseDiskUsage(raw: string): DiskUsageEntry[] {
  const entries: DiskUsageEntry[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("Filesystem")) continue;
    const columns = trimmed.split(/\s+/);
    if (columns.length < 6) continue;
    const filesystem = columns[0];
    const size = columns[1];
    const used = columns[2];
    const available = columns[3];
    const usePercent = columns[4];
    if (!filesystem || !size || !used || !available || !usePercent || !/^\d+%$/.test(usePercent)) continue;
    entries.push({
      filesystem,
      mountPoint: columns.slice(5).join(" "),
      size,
      used,
      available,
      usePercent,
    });
    if (entries.length >= 100) break;
  }
  return entries;
}

export function parseSystemAccounts(raw: string): SystemAccounts {
  const sections = splitSections(raw);
  const users: SystemAccounts["users"] = [];
  for (const line of sections.get("USERS") ?? []) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const [username, uidText, home, shell] = trimmed.split(":");
    if (!username) continue;
    users.push({
      username,
      uid: uidText && /^\d+$/.test(uidText) ? Number(uidText) : null,
      home: home || null,
      shell: shell || null,
      enabled: null,
      description: null,
    });
    if (users.length >= 200) break;
  }
  const groups: SystemAccounts["groups"] = [];
  for (const line of sections.get("GROUPS") ?? []) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const [name, gidText] = trimmed.split(":");
    if (!name) continue;
    groups.push({ name, gid: gidText && /^\d+$/.test(gidText) ? Number(gidText) : null });
    if (groups.length >= 200) break;
  }
  return { users, groups };
}

export function parseNetworkInfo(raw: string): NetworkInfo {
  const sections = splitSections(raw);
  const interfaces: NetworkInfo["interfaces"] = [];
  for (const line of sections.get("INTERFACES") ?? []) {
    const match = /^\d+:\s+([^:\s]+)(?:@\S+)?\s+(inet6?)\s+(\S+)/.exec(line.trim());
    const rawName = match?.[1];
    const familyToken = match?.[2];
    const address = match?.[3];
    if (!rawName || !familyToken || !address) continue;
    interfaces.push({
      name: rawName.split("@")[0] ?? rawName,
      family: familyToken === "inet6" ? "ipv6" : "ipv4",
      address,
    });
    if (interfaces.length >= 200) break;
  }
  const routes = (sections.get("ROUTES") ?? []).map((line) => line.trim()).filter(Boolean).slice(0, 100);
  const dnsServers: string[] = [];
  for (const line of sections.get("DNS") ?? []) {
    const match = /^\s*nameserver\s+(\S+)/.exec(line);
    const server = match?.[1];
    if (server && !dnsServers.includes(server)) dnsServers.push(server);
    if (dnsServers.length >= 20) break;
  }
  return { interfaces, routes, dnsServers };
}

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function asArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  return value === null || value === undefined ? [] : [value];
}

function text(value: unknown, fallback: string): string {
  if (typeof value === "string" && value.trim()) return value.trim();
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return fallback;
}

function nullableText(value: unknown): string | null {
  if (typeof value === "string" && value.trim()) return value.trim();
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return null;
}

function toNumber(value: unknown): number | null {
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value === "string" && value.trim() && Number.isFinite(Number(value))) return Number(value);
  return null;
}

function booleanOrNull(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null;
}

export function normalizeSystemInfo(raw: unknown): SystemInfo {
  const data = asRecord(raw);
  return {
    hostname: text(data.hostname, "Desconocido"),
    os: text(data.os, "Windows"),
    kernel: text(data.kernel, "No disponible"),
    architecture: text(data.architecture, "No disponible"),
    uptime: text(data.uptime, "No disponible"),
    loadAverage: text(data.loadAverage, "No disponible"),
    cpuCount: toNumber(data.cpuCount),
    memory: text(data.memory, "No disponible"),
  };
}

export function normalizeListeningPorts(raw: unknown): ListeningPort[] {
  const ports: ListeningPort[] = [];
  for (const item of asArray(raw)) {
    const data = asRecord(item);
    const port = toNumber(data.port);
    if (port === null || !Number.isInteger(port) || port < 1 || port > 65535) continue;
    ports.push({
      protocol: "tcp",
      address: text(data.address, "*"),
      port,
      process: nullableText(data.process),
      pid: toNumber(data.pid),
    });
    if (ports.length >= 200) break;
  }
  return ports;
}

export function normalizePortProcess(raw: unknown, fallbackPort: number): PortProcessInfo | null {
  if (raw === null || raw === undefined) return null;
  const data = asRecord(raw);
  if (Object.keys(data).length === 0) return null;
  return {
    port: toNumber(data.port) ?? fallbackPort,
    protocol: "tcp",
    address: text(data.address, "*"),
    process: nullableText(data.process),
    pid: toNumber(data.pid),
    user: nullableText(data.user),
    command: nullableText(data.command),
    workingDirectory: nullableText(data.workingDirectory),
  };
}

export function normalizeProcesses(raw: unknown): ProcessInfo[] {
  const processes: ProcessInfo[] = [];
  for (const item of asArray(raw)) {
    const data = asRecord(item);
    const pid = toNumber(data.pid);
    if (pid === null || !Number.isInteger(pid) || pid < 0) continue;
    const cpu = toNumber(data.cpuPercent);
    const memoryPercent = toNumber(data.memoryPercent);
    const memoryMb = toNumber(data.memoryMb);
    processes.push({
      user: nullableText(data.user),
      pid,
      cpuPercent: cpu === null ? null : round1(cpu),
      memoryPercent: memoryPercent === null ? null : round1(memoryPercent),
      memoryMb: memoryMb === null ? null : round1(memoryMb),
      name: text(data.name, "desconocido"),
      command: nullableText(data.command),
    });
    if (processes.length >= 200) break;
  }
  return processes;
}

export function normalizeDiskUsage(raw: unknown): DiskUsageEntry[] {
  const entries: DiskUsageEntry[] = [];
  for (const item of asArray(raw)) {
    const data = asRecord(item);
    const filesystem = nullableText(data.filesystem);
    if (!filesystem) continue;
    entries.push({
      filesystem,
      mountPoint: text(data.mountPoint, filesystem),
      size: text(data.size, "0"),
      used: text(data.used, "0"),
      available: text(data.available, "0"),
      usePercent: text(data.usePercent, "0%"),
    });
    if (entries.length >= 100) break;
  }
  return entries;
}

export function normalizeSystemAccounts(raw: unknown): SystemAccounts {
  const data = asRecord(raw);
  const users: SystemAccounts["users"] = [];
  for (const item of asArray(data.users)) {
    const entry = asRecord(item);
    const username = nullableText(entry.username);
    if (!username) continue;
    users.push({
      username,
      uid: toNumber(entry.uid),
      home: nullableText(entry.home),
      shell: nullableText(entry.shell),
      enabled: booleanOrNull(entry.enabled),
      description: nullableText(entry.description),
    });
    if (users.length >= 200) break;
  }
  const groups: SystemAccounts["groups"] = [];
  for (const item of asArray(data.groups)) {
    const entry = asRecord(item);
    const name = nullableText(entry.name);
    if (!name) continue;
    groups.push({ name, gid: toNumber(entry.gid) });
    if (groups.length >= 200) break;
  }
  return { users, groups };
}

export function normalizeNetworkInfo(raw: unknown): NetworkInfo {
  const data = asRecord(raw);
  const interfaces: NetworkInfo["interfaces"] = [];
  for (const item of asArray(data.interfaces)) {
    const entry = asRecord(item);
    const name = nullableText(entry.name);
    const address = nullableText(entry.address);
    if (!name || !address) continue;
    interfaces.push({
      name,
      family: entry.family === "ipv6" ? "ipv6" : "ipv4",
      address,
    });
    if (interfaces.length >= 200) break;
  }
  const routes = asArray(data.routes).flatMap((item) => {
    const route = nullableText(item);
    return route ? [route] : [];
  }).slice(0, 100);
  const dnsServers: string[] = [];
  for (const item of asArray(data.dnsServers)) {
    const server = nullableText(item);
    if (server && !dnsServers.includes(server)) dnsServers.push(server);
    if (dnsServers.length >= 20) break;
  }
  return { interfaces, routes, dnsServers };
}
