import type {
  LinuxFstabState,
  LinuxFsState,
  LinuxLvmLvState,
  LinuxMkfsState,
  LinuxStorageInventory,
} from "../interfaces/server-connector.js";

export const LINUX_STORAGE_HELPER = "/usr/local/sbin/infraops-storage-helper";
export const LINUX_STORAGE_INVENTORY_COMMAND = `sudo -n ${LINUX_STORAGE_HELPER} inventory 2>/dev/null || true`;

function num(value: string | undefined): number | null {
  if (!value || !/^[0-9]+$/.test(value)) return null;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

export function parseLinuxStorageInventory(raw: string): LinuxStorageInventory {
  const inventory: LinuxStorageInventory = { supported: true, mounts: [], fstab: [], lvm: { available: false, pvs: [], vgs: [], lvs: [] } };
  for (const line of raw.split(/\r?\n/)) {
    if (line === "LVM_AVAILABLE=1") inventory.lvm.available = true;
    else if (line.startsWith("MOUNT=")) {
      const [device, mountpoint, fstype, options] = line.slice(6).split("|");
      if (device && mountpoint?.startsWith("/") && fstype && options && inventory.mounts.length < 100) inventory.mounts.push({ device, mountpoint, fstype, options });
    } else if (line.startsWith("FSTAB=")) {
      const [spec, file, vfstype, options] = line.slice(6).split("|");
      if (spec && file && vfstype && options && inventory.fstab.length < 100) inventory.fstab.push({ spec, file, vfstype, options });
    } else if (line.startsWith("PV=")) {
      const [name, vg, size, free] = line.slice(3).split("|");
      if (name && inventory.lvm.pvs.length < 100) inventory.lvm.pvs.push({ name, vg: vg || null, sizeBytes: num(size), freeBytes: num(free) });
    } else if (line.startsWith("VG=")) {
      const [name, size, free, pvs] = line.slice(3).split("|");
      if (name && inventory.lvm.vgs.length < 50) inventory.lvm.vgs.push({ name, sizeBytes: num(size), freeBytes: num(free), pvCount: num(pvs) });
    } else if (line.startsWith("LV=")) {
      const [name, vg, size, attr] = line.slice(3).split("|");
      if (name && vg && inventory.lvm.lvs.length < 100) inventory.lvm.lvs.push({ name, vg, sizeBytes: num(size), attr: attr || null, snapshot: Boolean(attr?.startsWith("s") || attr?.startsWith("[s")) });
    }
  }
  return inventory;
}

export function parseLinuxLvmState(raw: string): LinuxLvmLvState {
  const [available, present, size] = (raw.trim().split(/\r?\n/).pop() ?? "").split("|");
  return { available: available === "1", present: present === "1", sizeBytes: num(size) };
}

export function parseLinuxFstabState(raw: string): LinuxFstabState {
  const [available, present, mounted, device, mountpoint, fstype, options] = (raw.trim().split(/\r?\n/).pop() ?? "").split("|");
  return {
    available: available === "1",
    present: present === "1",
    mounted: mounted === "1",
    device: device || null,
    mountpoint: mountpoint || null,
    fstype: fstype || null,
    options: options || null,
  };
}

export function parseLinuxMkfsState(raw: string): LinuxMkfsState {
  const [available, exists, mounted, fstype] = (raw.trim().split(/\r?\n/).pop() ?? "").split("|");
  return { available: available === "1", exists: exists === "1", mounted: mounted === "1", fstype: fstype || null };
}

export function parseLinuxFsState(raw: string): LinuxFsState {
  const [available, exists, mounted, fstype, device, deviceBytes, fsBytes] = (raw.trim().split(/\r?\n/).pop() ?? "").split("|");
  return {
    available: available === "1",
    exists: exists === "1",
    mounted: mounted === "1",
    fstype: fstype || null,
    device: device || null,
    deviceBytes: num(deviceBytes),
    fsBytes: num(fsBytes),
  };
}
