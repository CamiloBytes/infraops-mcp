import type {
  LinuxFileAclEntry,
  LinuxFileAclState,
  LinuxNfsExportState,
  LinuxQuotaEntry,
  LinuxQuotaInventory,
  LinuxQuotaState,
  LinuxSambaShareState,
  LinuxSharesInventory,
} from "../interfaces/server-connector.js";

export const LINUX_FS_HELPER = "/usr/local/sbin/infraops-fs-helper";
export const LINUX_QUOTA_INVENTORY_COMMAND = `sudo -n ${LINUX_FS_HELPER} quota-inventory 2>/dev/null || true`;
export const LINUX_SHARES_INVENTORY_COMMAND = `sudo -n ${LINUX_FS_HELPER} shares-inventory 2>/dev/null || true`;

function toInt(value: string | undefined): number | null {
  if (!value || !/^[0-9]+$/.test(value)) return null;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

export function parseLinuxFileAclState(raw: string): LinuxFileAclState {
  let available = false;
  let exists = false;
  let inAcl = false;
  const aclLines: string[] = [];
  for (const line of raw.split(/\r?\n/)) {
    if (line === "AVAILABLE=1") available = true;
    else if (line === "AVAILABLE=0") available = false;
    else if (line === "EXISTS=1") exists = true;
    else if (line === "EXISTS=0") exists = false;
    else if (line === "ACL_BEGIN") inAcl = true;
    else if (line === "ACL_END") inAcl = false;
    else if (inAcl) aclLines.push(line);
  }
  const aclText = aclLines.join("\n");
  const entries: LinuxFileAclEntry[] = [];
  for (const line of aclLines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const parts = trimmed.split(":");
    if (parts.length !== 3) continue;
    const type = parts[0];
    const name = parts[1];
    const permissions = parts[2];
    if ((type === "user" || type === "group") && name && permissions && /^[r-][w-][x-]$/.test(permissions)) {
      entries.push({ type, name, permissions });
    }
  }
  return { available, exists, entries, rawBase64: exists && aclText ? Buffer.from(aclText, "utf8").toString("base64") : "" };
}

export function aclEntriesMatch(current: readonly LinuxFileAclEntry[], requested: readonly LinuxFileAclEntry[]): boolean {
  return requested.every((entry) => current.some((existing) => existing.type === entry.type && existing.name === entry.name && existing.permissions === entry.permissions));
}

export function parseLinuxQuotaInventory(raw: string): LinuxQuotaInventory {
  const inventory: LinuxQuotaInventory = { supported: false, filesystems: [], users: [], groups: [] };
  for (const line of raw.split(/\r?\n/)) {
    if (line === "QUOTA_AVAILABLE=1") inventory.supported = true;
    else if (line === "QUOTA_AVAILABLE=0") inventory.supported = false;
    else if (line.startsWith("FILESYSTEM=")) {
      const [mountpoint, options] = line.slice("FILESYSTEM=".length).split("|");
      if (mountpoint?.startsWith("/") && options && inventory.filesystems.length < 50) inventory.filesystems.push({ mountpoint, options });
    } else if (line.startsWith("USER_QUOTA=") || line.startsWith("GROUP_QUOTA=")) {
      const isUser = line.startsWith("USER_QUOTA=");
      const value = line.slice((isUser ? "USER_QUOTA=" : "GROUP_QUOTA=").length);
      const [filesystem, name, used, soft, hard] = value.split("|");
      const usedKb = toInt(used);
      const softKb = toInt(soft);
      const hardKb = toInt(hard);
      if (!filesystem || !name || usedKb === null || softKb === null || hardKb === null) continue;
      const target = isUser ? inventory.users : inventory.groups;
      if (target.length >= 200) continue;
      const entry: LinuxQuotaEntry = { filesystem, name, usedKb, softKb, hardKb };
      target.push(entry);
    }
  }
  return inventory;
}

export function parseLinuxQuotaState(raw: string, targetType: "user" | "group", name: string, filesystem: string): LinuxQuotaState {
  const [available, exists, used, soft, hard] = raw.trim().split(/\r?\n/).pop()?.split("|") ?? [];
  return {
    available: available === "1",
    exists: exists === "1",
    filesystem,
    targetType,
    name,
    usedKb: toInt(used),
    softKb: toInt(soft),
    hardKb: toInt(hard),
  };
}

export function parseLinuxSharesInventory(raw: string): LinuxSharesInventory {
  const inventory: LinuxSharesInventory = {
    supported: true,
    samba: { available: false, active: false, shares: [] },
    nfs: { available: false, exports: [] },
  };
  for (const line of raw.split(/\r?\n/)) {
    if (line === "SAMBA_AVAILABLE=1") inventory.samba.available = true;
    else if (line === "SAMBA_ACTIVE=1") inventory.samba.active = true;
    else if (line === "NFS_AVAILABLE=1") inventory.nfs.available = true;
    else if (line.startsWith("NFS_EXPORT=")) {
      const [name, path, clients, options] = line.slice("NFS_EXPORT=".length).split("|");
      if (name && path?.startsWith("/") && clients && options && inventory.nfs.exports.length < 100) {
        inventory.nfs.exports.push({ name, path, clients, options });
      }
    }
  }
  return inventory;
}

export function parseLinuxNfsExportState(raw: string, name: string): LinuxNfsExportState {
  const trimmed = raw.trim().split(/\r?\n/).pop() ?? "";
  const parts = trimmed.split("|");
  const available = parts[0] === "1";
  const present = parts[1] === "1";
  if (!present) return { available, name, present: false, content: null, path: null, clients: null, options: null };
  let content = "";
  try { content = Buffer.from(parts[2] ?? "", "base64").toString("utf8"); } catch { content = ""; }
  const line = parts.slice(3).join("|");
  const match = /^(\/[^\s]+)\s+([^\s]+)\(([^()]+)\)$/.exec(line);
  return {
    available,
    name,
    present: true,
    content,
    path: match?.[1] ?? null,
    clients: match?.[2] ?? null,
    options: match?.[3] ?? null,
  };
}

export function parseLinuxSambaShareState(raw: string, name: string): LinuxSambaShareState {
  const trimmed = raw.trim().split(/\r?\n/).pop() ?? "";
  const [available, present, encodedPath, readOnly] = trimmed.split("|");
  if (present !== "1") return { available: available === "1", name, present: false, path: null, readOnly: null };
  let path = "";
  try { path = Buffer.from(encodedPath ?? "", "base64").toString("utf8"); } catch { path = ""; }
  return {
    available: available === "1",
    name,
    present: true,
    path: path || null,
    readOnly: readOnly === "1" ? true : readOnly === "0" ? false : null,
  };
}
