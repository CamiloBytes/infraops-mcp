import type { LinuxRepositoriesInventory, LinuxRepositoryEntry, LinuxRepositoryManager } from "../interfaces/server-connector.js";

export const LINUX_REPO_HELPER = "/usr/local/sbin/infraops-repo-helper";

export const LINUX_REPOSITORIES_INVENTORY_COMMAND = [
  "printf 'MANAGER='; if command -v apt-get >/dev/null 2>&1; then printf 'apt\\n'; elif command -v dnf >/dev/null 2>&1; then printf 'dnf\\n'; elif command -v yum >/dev/null 2>&1; then printf 'yum\\n'; elif command -v zypper >/dev/null 2>&1; then printf 'zypper\\n'; else printf '\\n'; fi;",
  "for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources /etc/yum.repos.d/*.repo /etc/zypp/repos.d/*.repo; do [ -f \"$f\" ] || continue; printf 'REPOFILE=%s|%s\\n' \"$(printf '%s' \"$f\" | base64 -w 0)\" \"$(base64 -w 0 < \"$f\")\"; done;",
  "for f in /etc/apt/trusted.gpg /etc/apt/trusted.gpg.d/* /etc/apt/keyrings/* /usr/share/keyrings/* /etc/pki/rpm-gpg/* /etc/RPM-GPG-KEY*; do [ -f \"$f\" ] || continue; printf 'KEYFILE=%s\\n' \"$(printf '%s' \"$f\" | base64 -w 0)\"; done | head -n 200;",
].join(" ");

function decode(value: string): string {
  try {
    return Buffer.from(value.trim(), "base64").toString("utf8");
  } catch {
    return "";
  }
}

function isManager(value: string): value is LinuxRepositoryManager {
  return value === "apt" || value === "dnf" || value === "yum" || value === "zypper";
}

function checkLocalKeys(references: string[], keyFiles: Set<string>): boolean | null {
  if (!references.length) return null;
  const local = references.map((item) => item.replace(/^file:\/\//, ""));
  const localPaths = local.filter((item) => item.startsWith("/"));
  if (!localPaths.length) return null;
  return localPaths.every((item) => keyFiles.has(item));
}

function repoEntry(entry: Omit<LinuxRepositoryEntry, "keyPresent" | "signatureStatus"> & { keyPresent?: boolean | null }): LinuxRepositoryEntry {
  const keyPresent = entry.keyPresent ?? null;
  const signatureStatus = !entry.gpgCheck ? "disabled" : keyPresent === false ? "missing-key" : "ok";
  return { ...entry, keyPresent, signatureStatus };
}

function parseAptList(file: string, base: string, content: string, keyFiles: Set<string>, keyPresentDefault: boolean | null): LinuxRepositoryEntry[] {
  const entries: LinuxRepositoryEntry[] = [];
  const lines = content.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    let line = lines[index]!.trim();
    if (!line) continue;
    let enabled = true;
    const disabled = /^#\s*INFRAOPS-DISABLED\s+(.*)$/.exec(line);
    if (disabled) {
      enabled = false;
      line = disabled[1]!.trim();
    }
    const match = /^(deb|deb-src)\s+(?:\[([^\]]*)\]\s+)?(\S+)\s+(\S+)(?:\s+(.*))?$/.exec(line);
    if (!match) continue;
    const options = match[2] ?? "";
    const uri = match[3] ?? "";
    const suite = match[4] ?? "";
    const components = (match[5] ?? "").split(/\s+/).filter(Boolean);
    const signedBy = [...options.matchAll(/(?:^|\s)signed-by=(\S+)/g)].map((item) => item[1]!);
    const keyPresent = signedBy.length ? checkLocalKeys(signedBy, keyFiles) : keyPresentDefault;
    entries.push(repoEntry({
      id: `${base}:${index + 1}`, manager: "apt", sourceFile: file, name: suite || uri, enabled,
      uri, suites: suite ? [suite] : [], components, gpgCheck: true, keyReferences: signedBy, keyPresent,
    }));
  }
  return entries;
}

function parseAptSources(file: string, base: string, content: string, keyFiles: Set<string>, keyPresentDefault: boolean | null): LinuxRepositoryEntry[] {
  const entries: LinuxRepositoryEntry[] = [];
  const stanzas = content.trim().split(/\r?\n\s*\r?\n/).filter((item) => item.trim());
  stanzas.forEach((stanza, index) => {
    const fields = new Map<string, string>();
    for (const rawLine of stanza.split(/\r?\n/)) {
      const line = rawLine.trim();
      const match = /^([A-Za-z-]+):\s*(.*)$/.exec(line);
      if (match?.[1]) fields.set(match[1].toLowerCase(), match[2]!.trim());
    }
    const types = (fields.get("types") ?? "").split(/\s+/).filter(Boolean);
    const uri = (fields.get("uris") ?? "").split(/\s+/).filter(Boolean)[0] ?? "";
    if (!types.some((item) => item === "deb" || item === "deb-src") || !uri) return;
    const suites = (fields.get("suites") ?? "").split(/\s+/).filter(Boolean);
    const components = (fields.get("components") ?? "").split(/\s+/).filter(Boolean);
    const signedBy = (fields.get("signed-by") ?? "").split(/\s+/).filter(Boolean);
    const enabled = (fields.get("enabled") ?? "yes").trim().toLowerCase() !== "no";
    const keyPresent = signedBy.length ? checkLocalKeys(signedBy, keyFiles) : keyPresentDefault;
    entries.push(repoEntry({
      id: `${base}:${index + 1}`, manager: "apt", sourceFile: file, name: suites[0] ?? uri, enabled,
      uri, suites, components, gpgCheck: true, keyReferences: signedBy, keyPresent,
    }));
  });
  return entries;
}

function parseRepoIni(file: string, base: string, content: string, manager: LinuxRepositoryManager, keyFiles: Set<string>): LinuxRepositoryEntry[] {
  const entries: LinuxRepositoryEntry[] = [];
  let section: string | null = null;
  let fields = new Map<string, string>();
  const flush = () => {
    if (!section) return;
    const gpgCheck = (fields.get("gpgcheck") ?? "1").trim() !== "0";
    const enabled = (fields.get("enabled") ?? "1").trim() !== "0";
    const keyReferences = (fields.get("gpgkey") ?? "").split(/[\s,]+/).filter(Boolean);
    const uri = fields.get("baseurl") ?? fields.get("mirrorlist") ?? fields.get("metalink") ?? "";
    entries.push(repoEntry({
      id: `${base}:${section}`, manager, sourceFile: file, name: fields.get("name") ?? section, enabled,
      uri: uri.split(/\s+/)[0] ?? "", suites: [], components: [], gpgCheck, keyReferences,
      keyPresent: checkLocalKeys(keyReferences, keyFiles),
    }));
  };
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const header = /^\[([^\]]+)\]$/.exec(line);
    if (header) {
      flush();
      section = header[1]!.trim();
      fields = new Map();
      continue;
    }
    const pair = /^([A-Za-z0-9_.-]+)\s*=\s*(.*)$/.exec(line);
    if (pair?.[1] && section) fields.set(pair[1].toLowerCase(), pair[2]!.trim());
  }
  flush();
  return entries;
}

export function parseLinuxRepositoriesInventory(raw: string): LinuxRepositoriesInventory {
  let manager: LinuxRepositoryManager | null = null;
  const repoFiles: Array<{ path: string; content: string }> = [];
  const keyFiles = new Set<string>();
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.startsWith("MANAGER=")) {
      const candidate = trimmed.slice("MANAGER=".length);
      if (isManager(candidate)) manager = candidate;
    } else if (trimmed.startsWith("REPOFILE=")) {
      const [pathEncoded, contentEncoded = ""] = trimmed.slice("REPOFILE=".length).split("|");
      const path = decode(pathEncoded ?? "");
      if (!path.startsWith("/") || path.includes("..")) continue;
      repoFiles.push({ path, content: decode(contentEncoded) });
    } else if (trimmed.startsWith("KEYFILE=")) {
      const path = decode(trimmed.slice("KEYFILE=".length));
      if (path.startsWith("/")) keyFiles.add(path);
    }
  }
  const trustedApt = [...keyFiles].some((item) => item.startsWith("/etc/apt/trusted.gpg"));
  const defaultAptKeyPresent = trustedApt ? true : null;
  const repositories: LinuxRepositoryEntry[] = [];
  for (const file of repoFiles.slice(0, 100)) {
    const base = file.path.split("/").pop() ?? "";
    if (!base) continue;
    if (file.path.startsWith("/etc/apt/sources.list.d/") && file.path.endsWith(".sources")) {
      repositories.push(...parseAptSources(file.path, base, file.content, keyFiles, defaultAptKeyPresent));
    } else if (file.path === "/etc/apt/sources.list" || (file.path.startsWith("/etc/apt/sources.list.d/") && file.path.endsWith(".list"))) {
      repositories.push(...parseAptList(file.path, base, file.content, keyFiles, defaultAptKeyPresent));
    } else if (file.path.startsWith("/etc/yum.repos.d/") || file.path.startsWith("/etc/zypp/repos.d/")) {
      const repoManager = file.path.startsWith("/etc/zypp/repos.d/") ? "zypper" : (manager === "yum" ? "yum" : "dnf");
      repositories.push(...parseRepoIni(file.path, base, file.content, repoManager, keyFiles));
    }
  }
  return {
    supported: true,
    manager,
    repositories: repositories.filter((item) => item.id.length <= 160).slice(0, 200),
  };
}
