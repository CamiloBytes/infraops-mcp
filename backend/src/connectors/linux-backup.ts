import type { LinuxBackupInventory, LinuxBackupState } from "../interfaces/server-connector.js";

export const LINUX_BACKUP_HELPER = "/usr/local/sbin/infraops-backup-helper";
export const LINUX_BACKUP_DIRECTORY = "/var/backups/infraops";
export const LINUX_BACKUP_INVENTORY_COMMAND = `sudo -n ${LINUX_BACKUP_HELPER} inventory 2>/dev/null || true`;

export function parseLinuxBackupInventory(raw: string): LinuxBackupInventory {
  const inventory: LinuxBackupInventory = { supported: true, available: false, directory: LINUX_BACKUP_DIRECTORY, backups: [] };
  for (const line of raw.split(/\r?\n/)) {
    if (line === "BACKUP_AVAILABLE=1") inventory.available = true;
    else if (line.startsWith("BACKUP=")) {
      const [name, size, modifiedAt, sha256, valid] = line.slice("BACKUP=".length).split("|");
      const parsedSize = size && /^[0-9]+$/.test(size) ? Number(size) : null;
      if (name && inventory.backups.length < 50) {
        inventory.backups.push({
          name,
          path: `${LINUX_BACKUP_DIRECTORY}/${name}.tar.gz`,
          sizeBytes: parsedSize !== null && Number.isSafeInteger(parsedSize) ? parsedSize : null,
          modifiedAt: modifiedAt || null,
          sha256: sha256 && /^[0-9a-f]{64}$/.test(sha256) ? sha256 : null,
          valid: valid === "1",
        });
      }
    }
  }
  return inventory;
}

export function parseLinuxBackupState(raw: string, name: string): LinuxBackupState {
  const [available, present, size, sha256] = (raw.trim().split(/\r?\n/).pop() ?? "").split("|");
  if (present !== "1") return { available: available === "1", name, present: false, sizeBytes: null, sha256: null };
  const parsedSize = size && /^[0-9]+$/.test(size) ? Number(size) : null;
  return {
    available: available === "1",
    name,
    present: true,
    sizeBytes: parsedSize !== null && Number.isSafeInteger(parsedSize) ? parsedSize : null,
    sha256: sha256 && /^[0-9a-f]{64}$/.test(sha256) ? sha256 : null,
  };
}
