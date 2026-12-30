import type {
  CertificateInfo,
  FilePermissionInfo,
  FirewallRuleInfo,
  FolderUsage,
  LogLevel,
  LogSearchMatch,
  LogSearchResult,
  LinuxSecurityUpdate,
  LogSources,
  NetworkConnectionInfo,
  PackageInfo,
  PackageUpdate,
  RebootStatus,
  RemoteDirectoryEntry,
  RemoteDirectoryListing,
  RemoteFileMatch,
  RemoteFileSearchResult,
  RemoteTextFile,
  ScheduledTaskInfo,
  SharedFolderInfo,
  TimeSyncStatus,
} from "../interfaces/server-connector.js";

export const MAX_DIRECTORY_ENTRIES = 200;
export const MAX_TEXT_BYTES = 64 * 1024;
export const MAX_FILE_SEARCH_RESULTS = 200;
export const MAX_FILE_SEARCH_SCANNED = 1000;
export const MAX_SEARCH_LINES = 2000;
export const MAX_SEARCH_MATCHES = 100;
export const MAX_INVENTORY_ITEMS = 200;

export const logLevels: readonly LogLevel[] = ["debug", "info", "warning", "error", "critical"];
const logPriority: Record<LogLevel, string> = { debug: "7", info: "6", warning: "4", error: "3", critical: "2" };
const windowsEventLevel: Record<LogLevel, number> = { critical: 1, error: 2, warning: 3, info: 4, debug: 5 };
const isoDatePattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

export function shellQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

export function validateLogFilters(level: LogLevel | undefined, since: string | undefined): void {
  if (level !== undefined && !logLevels.includes(level)) throw new Error("El nivel de log no es válido");
  if (since !== undefined && (!isoDatePattern.test(since) || Number.isNaN(Date.parse(since)))) {
    throw new Error("La fecha since debe estar en formato ISO 8601 con zona horaria");
  }
}

export function journalPriority(level: LogLevel | undefined): string | null {
  return level ? logPriority[level] : null;
}

export function windowsLevel(level: LogLevel | undefined): number | null {
  return level ? windowsEventLevel[level] : null;
}

export function validateSearchPattern(pattern: string): string {
  if (pattern.length < 1 || pattern.length > 100 || /[\u0000-\u001f\u007f]/.test(pattern)) {
    throw new Error("El patrón de búsqueda no es válido");
  }
  return pattern;
}

export function matchesFilePattern(name: string, pattern: string): boolean {
  const target = name.toLowerCase();
  const normalized = pattern.toLowerCase();
  if (!/[*?]/.test(normalized)) return target.includes(normalized);
  const escaped = normalized.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`).test(target);
}

export function validateSearchLimits(lines: number | undefined, maxMatches: number | undefined): { lines: number; maxMatches: number } {
  const resolvedLines = lines ?? 500;
  const resolvedMatches = maxMatches ?? 20;
  if (!Number.isInteger(resolvedLines) || resolvedLines < 1 || resolvedLines > MAX_SEARCH_LINES) {
    throw new Error(`El número de líneas a revisar debe estar entre 1 y ${MAX_SEARCH_LINES}`);
  }
  if (!Number.isInteger(resolvedMatches) || resolvedMatches < 1 || resolvedMatches > MAX_SEARCH_MATCHES) {
    throw new Error(`El número de coincidencias debe estar entre 1 y ${MAX_SEARCH_MATCHES}`);
  }
  return { lines: resolvedLines, maxMatches: resolvedMatches };
}

function clampLine(line: string, max = 1000): string {
  return line.length > max ? `${line.slice(0, max)}…` : line;
}

export function parseLogSearch(raw: string, source: string, pattern: string, maxMatches: number): LogSearchResult {
  const matches: LogSearchMatch[] = [];
  for (const line of raw.split(/\r?\n/)) {
    if (matches.length >= maxMatches) break;
    const match = /^(\d+):(.*)$/.exec(line);
    if (!match) continue;
    const lineNumber = Number(match[1]);
    if (!Number.isInteger(lineNumber)) continue;
    matches.push({ line: lineNumber, text: clampLine(match[2] ?? "") });
  }
  return { source, pattern, matches, truncated: matches.length >= maxMatches };
}

export function normalizeLogSearch(raw: unknown, fallbackSource: string, pattern: string, maxMatches: number): LogSearchResult {
  const data = asRecord(raw);
  const matches: LogSearchMatch[] = [];
  for (const item of asArray(data.matches)) {
    if (matches.length >= maxMatches) break;
    const entry = asRecord(item);
    const line = toNumber(entry.line);
    const text = nullableText(entry.text);
    if (line === null || text === null) continue;
    matches.push({ line: Math.trunc(line), text: clampLine(text) });
  }
  return {
    source: nullableText(data.source) ?? fallbackSource,
    pattern,
    matches,
    truncated: data.truncated === true || matches.length >= maxMatches,
  };
}

export function parseLogSources(raw: string): LogSources {
  const files: string[] = [];
  const units: string[] = [];
  let section = "";
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed === "--INFRAOPS-FILES--") { section = "files"; continue; }
    if (trimmed === "--INFRAOPS-UNITS--") { section = "units"; continue; }
    if (!trimmed) continue;
    if (section === "files" && files.length < 100) files.push(trimmed);
    if (section === "units" && units.length < 100) units.push(trimmed);
  }
  return { files, units, eventLogs: [] };
}

export function normalizeLogSources(raw: unknown): LogSources {
  const data = asRecord(raw);
  return {
    files: stringArray(data.files).slice(0, 100),
    units: stringArray(data.units).slice(0, 100),
    eventLogs: stringArray(data.eventLogs).slice(0, 20),
  };
}

// --- Archivos ---

export function normalizeDirectoryListing(raw: unknown, path: string, limit: number): RemoteDirectoryListing {
  const data = asRecord(raw);
  const entries: RemoteDirectoryEntry[] = [];
  for (const item of asArray(Array.isArray(raw) ? raw : data.entries)) {
    if (entries.length >= limit) break;
    const entry = asRecord(item);
    const name = nullableText(entry.name);
    if (!name || name === "." || name === ".." || name.includes("/") || name.includes("\\")) continue;
    const typeValue = entry.type;
    const type: RemoteDirectoryEntry["type"] = typeValue === "file" || typeValue === "directory" || typeValue === "symlink" ? typeValue : "other";
    entries.push({
      name,
      type,
      size: toNumber(entry.size),
      modifiedAt: normalizeDate(entry.modifiedAt),
    });
  }
  const source = Array.isArray(raw) ? [] : asArray(data.entries);
  return {
    path,
    entries,
    truncated: (data.truncated === true) || source.length > limit,
  };
}

export function normalizeTextFile(raw: unknown, path: string, maxBytes: number): RemoteTextFile {
  const data = asRecord(raw);
  const content = typeof data.content === "string" ? data.content.slice(0, maxBytes) : "";
  const size = toNumber(data.size) ?? Buffer.byteLength(content, "utf8");
  const declaredTruncated = typeof data.truncated === "boolean" ? data.truncated : undefined;
  return {
    path,
    size,
    content,
    truncated: declaredTruncated === true || (declaredTruncated === undefined && size > maxBytes),
  };
}

export function normalizeFileSearch(raw: unknown, root: string, pattern: string, maxResults: number): RemoteFileSearchResult {
  const data = asRecord(raw);
  const entries = asArray(Array.isArray(raw) ? raw : data.entries);
  const matches: RemoteFileMatch[] = [];
  let scanned = 0;
  for (const item of entries) {
    if (scanned >= MAX_FILE_SEARCH_SCANNED) break;
    scanned += 1;
    if (matches.length >= maxResults) continue;
    const entry = asRecord(item);
    const path = nullableText(entry.path);
    const name = nullableText(entry.name);
    if (!path || !name) continue;
    if (!matchesFilePattern(name, pattern)) continue;
    const typeValue = entry.type;
    const type: RemoteFileMatch["type"] = typeValue === "file" || typeValue === "directory" || typeValue === "symlink" ? typeValue : "other";
    matches.push({ path, name, type, size: toNumber(entry.size), modifiedAt: normalizeDate(entry.modifiedAt) });
  }
  return {
    root: nullableText(data.root) ?? root,
    pattern,
    matches,
    scanned,
    truncated: data.truncated === true || entries.length > scanned || matches.length >= maxResults,
  };
}

export function parseFolderUsage(raw: string, path: string): FolderUsage {
  const kilobytes = Number(raw.trim().split(/\s+/)[0]);
  const bytes = Number.isFinite(kilobytes) && kilobytes >= 0 ? Math.round(kilobytes * 1024) : 0;
  return { path, bytes, humanSize: formatBytes(bytes) };
}

export function normalizeFolderUsage(raw: unknown, path: string): FolderUsage {
  const data = asRecord(raw);
  const bytes = Math.max(0, Math.round(toNumber(data.bytes) ?? 0));
  return { path, bytes, humanSize: nullableText(data.humanSize) ?? formatBytes(bytes) };
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GiB`;
}

export function parsePermissions(raw: string, path: string): FilePermissionInfo {
  const [statPart = "", aclPart = ""] = raw.split("--INFRAOPS-ACL--");
  const columns = statPart.trim().split(/\s+/);
  const owner = columns[0] || null;
  const group = columns[1] || null;
  const mode = columns[2] || null;
  const acl = aclPart.split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith("#")).slice(0, 50);
  return { path, owner, group, mode, acl };
}

export function parseShares(raw: string): SharedFolderInfo[] {
  const shares: SharedFolderInfo[] = [];
  let current: { name: string; path: string | null; comment: string | null; permissions: string[] } | null = null;
  function flush() {
    if (current && current.name.toLowerCase() !== "global" && shares.length < 100) {
      shares.push({ name: current.name, path: current.path, description: current.comment, permissions: current.permissions });
    }
    current = null;
  }
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith(";")) continue;
    const section = /^\[([^\]]+)\]$/.exec(trimmed);
    if (section?.[1]) {
      flush();
      current = { name: section[1].trim(), path: null, comment: null, permissions: [] };
      continue;
    }
    if (!current) continue;
    const keyValue = /^([^=]+?)\s*=\s*(.*)$/.exec(trimmed);
    if (!keyValue) continue;
    const key = (keyValue[1] ?? "").trim().toLowerCase();
    const value = (keyValue[2] ?? "").trim();
    if (key === "path") current.path = value || null;
    else if (key === "comment") current.comment = value || null;
    else if (["read only", "writable", "write list", "valid users", "valid groups", "browseable", "guest ok"].includes(key)) {
      current.permissions.push(`${key}=${value}`);
    }
  }
  flush();
  return shares;
}

// --- Inventario ---

export function parsePackages(raw: string, filter: string | undefined, limit: number): PackageInfo[] {
  const term = filter?.trim().toLowerCase() ?? "";
  const packages: PackageInfo[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const [name, version] = line.trim().split("|");
    if (!name || !version) continue;
    if (term && !name.toLowerCase().includes(term)) continue;
    packages.push({ name, version });
    if (packages.length >= limit) break;
  }
  return packages;
}

export function normalizePackages(raw: unknown, filter: string | undefined, limit: number): PackageInfo[] {
  const term = filter?.trim().toLowerCase() ?? "";
  const packages: PackageInfo[] = [];
  for (const item of asArray(raw)) {
    if (packages.length >= limit) break;
    const entry = asRecord(item);
    const name = nullableText(entry.name);
    const version = nullableText(entry.version) ?? "";
    if (!name || (term && !name.toLowerCase().includes(term))) continue;
    packages.push({ name, version });
  }
  return packages;
}

export function stripRpmArchitecture(name: string): string {
  return name.replace(/\.(x86_64|noarch|i686|aarch64|ppc64le|s390x|armv7hl)$/i, "");
}

export function parsePendingUpdates(raw: string): PackageUpdate[] {
  const updates: PackageUpdate[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const [name, currentVersion, availableVersion, repository] = line.trim().split("|");
    if (!name) continue;
    updates.push({
      name,
      currentVersion: currentVersion || null,
      availableVersion: availableVersion || null,
      ...(repository ? { repository } : {}),
    });
    if (updates.length >= MAX_INVENTORY_ITEMS) break;
  }
  return updates;
}

const linuxPackageNamePattern = /^[a-z0-9][a-z0-9+._-]{0,80}$/;
const linuxSecurityIdentifierPattern = /^[A-Za-z0-9][A-Za-z0-9+._:-]{0,160}$/;

export function isValidLinuxPackageName(value: string): boolean {
  return linuxPackageNamePattern.test(value);
}

export function parseLinuxSecurityUpdates(raw: string): LinuxSecurityUpdate[] {
  const updates: LinuxSecurityUpdate[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const [name, currentVersion, availableVersion, repository] = line.trim().split("|");
    if (!name || !linuxSecurityIdentifierPattern.test(name)) continue;
    updates.push({
      name,
      currentVersion: currentVersion || null,
      availableVersion: availableVersion || null,
      repository: repository || null,
    });
    if (updates.length >= MAX_INVENTORY_ITEMS) break;
  }
  return updates;
}

export function normalizePendingUpdates(raw: unknown): PackageUpdate[] {
  const updates: PackageUpdate[] = [];
  for (const item of asArray(raw)) {
    const entry = asRecord(item);
    const name = nullableText(entry.name);
    if (!name) continue;
    const repository = nullableText(entry.repository);
    updates.push({
      name,
      currentVersion: nullableText(entry.currentVersion),
      availableVersion: nullableText(entry.availableVersion),
      ...(repository ? { repository } : {}),
    });
    if (updates.length >= MAX_INVENTORY_ITEMS) break;
  }
  return updates;
}

export function parseFirewallRules(raw: string, limit: number): FirewallRuleInfo[] {
  const rules: FirewallRuleInfo[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (/^Status:/i.test(trimmed) || /^To\s+Action\s+From$/i.test(trimmed) || /^-+(?:\s+-+)*$/.test(trimmed)) continue;
    const actionMatch = /\b(ALLOW|DENY|ACCEPT|DROP|REJECT|allow|deny|accept|drop|reject)\b/.exec(trimmed);
    rules.push({
      name: clampLine(trimmed, 160),
      action: actionMatch?.[1]?.toUpperCase() ?? null,
      details: clampLine(trimmed, 500),
    });
    if (rules.length >= limit) break;
  }
  return rules;
}

export function normalizeFirewallRules(raw: unknown, limit: number): FirewallRuleInfo[] {
  const rules: FirewallRuleInfo[] = [];
  for (const item of asArray(raw)) {
    const entry = asRecord(item);
    const name = nullableText(entry.name);
    if (!name) continue;
    rules.push({ name: clampLine(name, 160), action: nullableText(entry.action), details: clampLine(nullableText(entry.details) ?? "", 500) });
    if (rules.length >= limit) break;
  }
  return rules;
}

export function parseScheduledTasks(raw: string, limit: number): ScheduledTaskInfo[] {
  const tasks: ScheduledTaskInfo[] = [];
  const [cronPart = "", timersPart = ""] = raw.split("--INFRAOPS-TIMERS--");
  for (const line of cronPart.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed === "--INFRAOPS-CRON--") continue;
    tasks.push({ name: clampLine(trimmed, 160), schedule: clampLine(trimmed, 200), nextRun: null, state: "cron", source: "cron" });
    if (tasks.length >= limit) return tasks;
  }
  for (const line of timersPart.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const columns = trimmed.split(/\s+/);
    const unit = columns.find((column) => column.endsWith(".timer")) ?? clampLine(trimmed, 100);
    tasks.push({
      name: unit,
      schedule: columns.slice(0, 2).join(" "),
      nextRun: columns.slice(0, 2).join(" "),
      state: "timer",
      source: "systemd",
    });
    if (tasks.length >= limit) break;
  }
  return tasks;
}

export function normalizeScheduledTasks(raw: unknown, limit: number): ScheduledTaskInfo[] {
  const tasks: ScheduledTaskInfo[] = [];
  for (const item of asArray(raw)) {
    const entry = asRecord(item);
    const name = nullableText(entry.name);
    if (!name) continue;
    tasks.push({
      name: clampLine(name, 200),
      schedule: nullableText(entry.schedule),
      nextRun: normalizeDate(entry.nextRun),
      state: nullableText(entry.state),
      source: nullableText(entry.source),
    });
    if (tasks.length >= limit) break;
  }
  return tasks;
}

export function parseRebootStatus(raw: string): RebootStatus {
  const reasons = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean).slice(0, 20);
  return { required: reasons.length > 0, reasons };
}

export function normalizeRebootStatus(raw: unknown): RebootStatus {
  const data = asRecord(raw);
  const reasons = stringArray(data.reasons).slice(0, 20);
  return { required: data.required === true || reasons.length > 0, reasons };
}

export function parseTimeSync(raw: string): TimeSyncStatus {
  const lines = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const values = new Map<string, string>();
  for (const line of lines) {
    const index = line.indexOf("=");
    if (index > 0) values.set(line.slice(0, index), line.slice(index + 1));
  }
  const toBool = (value: string | undefined): boolean | null => {
    if (value === undefined) return null;
    if (/^(yes|true|1|on)$/i.test(value)) return true;
    if (/^(no|false|0|off)$/i.test(value)) return false;
    return null;
  };
  const synchronized = toBool(values.get("NTPSynchronized"));
  const configured = toBool(values.get("NTP"));
  const timezone = values.get("Timezone") ?? null;
  return {
    synchronized,
    configured,
    timezone,
    detail: synchronized === null && configured === null ? clampLine(lines.slice(0, 3).join(" | "), 500) || null : null,
  };
}

export function normalizeTimeSync(raw: unknown): TimeSyncStatus {
  const data = asRecord(raw);
  return {
    synchronized: typeof data.synchronized === "boolean" ? data.synchronized : null,
    configured: typeof data.configured === "boolean" ? data.configured : null,
    timezone: nullableText(data.timezone),
    detail: nullableText(data.detail),
  };
}

export function parseConnections(raw: string, limit: number): NetworkConnectionInfo[] {
  const connections: NetworkConnectionInfo[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("State") || trimmed.startsWith("Recv-Q")) continue;
    const columns = trimmed.split(/\s+/);
    if (columns.length < 5) continue;
    const state = columns[0];
    const local = splitEndpoint(columns[3] ?? "");
    const remote = splitEndpoint(columns[4] ?? "");
    if (!state || !local) continue;
    const processMatch = /users:\(\("([^"]+)",pid=(\d+)/.exec(columns.slice(5).join(" "));
    connections.push({
      protocol: "tcp",
      localAddress: local.address,
      localPort: local.port,
      remoteAddress: remote?.address ?? null,
      remotePort: remote?.port ?? null,
      state,
      process: processMatch?.[1] ?? null,
      pid: processMatch?.[2] ? Number(processMatch[2]) : null,
    });
    if (connections.length >= limit) break;
  }
  return connections;
}

export function normalizeConnections(raw: unknown, limit: number): NetworkConnectionInfo[] {
  const connections: NetworkConnectionInfo[] = [];
  for (const item of asArray(raw)) {
    const entry = asRecord(item);
    const state = nullableText(entry.state) ?? "unknown";
    connections.push({
      protocol: nullableText(entry.protocol) ?? "tcp",
      localAddress: nullableText(entry.localAddress) ?? "*",
      localPort: toNumber(entry.localPort),
      remoteAddress: nullableText(entry.remoteAddress),
      remotePort: toNumber(entry.remotePort),
      state,
      process: nullableText(entry.process),
      pid: toNumber(entry.pid),
    });
    if (connections.length >= limit) break;
  }
  return connections;
}

export function normalizeCertificates(raw: unknown): CertificateInfo[] {
  const certificates: CertificateInfo[] = [];
  for (const item of asArray(raw)) {
    const entry = asRecord(item);
    const subject = nullableText(entry.subject);
    const validTo = normalizeDate(entry.validTo);
    if (!subject || !validTo) continue;
    certificates.push({
      subject,
      issuer: nullableText(entry.issuer),
      validFrom: normalizeDate(entry.validFrom),
      validTo,
      daysRemaining: toNumber(entry.daysRemaining),
      source: nullableText(entry.source) ?? "certificado",
      serialNumber: nullableText(entry.serialNumber),
      thumbprint: nullableText(entry.thumbprint),
    });
    if (certificates.length >= MAX_INVENTORY_ITEMS) break;
  }
  return certificates;
}

// --- Helpers ---

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function asArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  return value === null || value === undefined ? [] : [value];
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

function stringArray(value: unknown): string[] {
  return asArray(value).flatMap((item) => {
    const text = nullableText(item);
    return text ? [text] : [];
  });
}

function normalizeDate(value: unknown): string | null {
  if (typeof value === "string" && value.trim()) return value.trim();
  if (typeof value === "number" && Number.isFinite(value)) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date.toISOString();
  }
  return null;
}

function splitEndpoint(value: string): { address: string; port: number | null } | null {
  if (!value) return null;
  const separator = value.lastIndexOf(":");
  if (separator <= 0) return null;
  let address = value.slice(0, separator);
  if (address.startsWith("[") && address.endsWith("]")) address = address.slice(1, -1);
  const zone = address.indexOf("%");
  if (zone >= 0) address = address.slice(0, zone);
  const portText = value.slice(separator + 1);
  const port = /^\d+$/.test(portText) ? Number(portText) : null;
  return { address: address || "*", port };
}

export interface LinuxFirewallPortSnapshot {
  active: boolean;
  present: boolean;
}

/** Interpreta `ufw status` buscando el estado activo y una regla ALLOW para el puerto/protocolo. */
export function parseUfwPortRuleState(raw: string, rule: { port: number; protocol: "tcp" | "udp" }): LinuxFirewallPortSnapshot {
  const lines = raw.split(/\r?\n/);
  const active = lines.some((line) => /^Status:\s*active\b/i.test(line.trim()));
  const expected = `${rule.port}/${rule.protocol}`;
  const portOnly = String(rule.port);
  let present = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("--")) continue;
    const match = /^(.*?)\s+ALLOW(?:\s+IN)?\s+/i.exec(trimmed);
    if (!match) continue;
    const target = (match[1] ?? "").replace(/\(v6\)/i, "").trim().split(/\s+/)[0] ?? "";
    if (target === expected || target === portOnly) {
      present = true;
      break;
    }
  }
  return { active, present };
}

/** Interpreta la salida `STATE=...`/`PERMANENT=...` de `firewall-cmd`. */
export function parseFirewalldPortRuleState(raw: string): LinuxFirewallPortSnapshot {
  let active = false;
  let present = false;
  for (const line of raw.split(/\r?\n/)) {
    const separator = line.indexOf("=");
    if (separator < 0) continue;
    const key = line.slice(0, separator).trim();
    const value = line.slice(separator + 1).trim().toLowerCase();
    if (key === "STATE") active = value === "running";
    if (key === "PERMANENT") present = value === "yes";
  }
  return { active, present };
}
