import type { LinuxSystemInventory } from "../interfaces/server-connector.js";

export const LINUX_SYSTEM_INVENTORY_COMMAND = [
  "printf '%s\\n' '==HOSTNAME=='; hostname",
  "printf '%s\\n' '==OS_RELEASE=='; cat /etc/os-release 2>/dev/null || true",
  "printf '%s\\n' '==KERNEL=='; uname -sr",
  "printf '%s\\n' '==ARCH=='; uname -m",
  "printf '%s\\n' '==VIRT=='; systemd-detect-virt 2>/dev/null || true",
  "printf '%s\\n' '==BOOT=='; date -u -d \"$(uptime -s 2>/dev/null)\" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || uptime -s 2>/dev/null || true",
  "printf '%s\\n' '==UPTIME=='; uptime -p 2>/dev/null || uptime",
  "printf '%s\\n' '==TZ=='; timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || true",
  "printf '%s\\n' '==LOCALE=='; locale 2>/dev/null | awk -F= '/^LANG=/{print $2; exit}'",
  "printf '%s\\n' '==PKGMGR=='; for m in apt-get dnf yum zypper; do command -v $m >/dev/null 2>&1 && printf '%s ' $m; done; echo",
  "printf '%s\\n' '==CPU=='; awk -F: '/model name/{gsub(/^ /,\"\",$2); print $2; exit}' /proc/cpuinfo",
  "printf '%s\\n' '==CPUCOUNT=='; nproc 2>/dev/null || getconf _NPROCESSORS_ONLN",
  "printf '%s\\n' '==LOAD=='; awk '{print $1, $2, $3}' /proc/loadavg",
  "printf '%s\\n' '==MEMINFO=='; awk '/^MemTotal:|^MemAvailable:|^SwapTotal:|^SwapFree:/{print $1, $2}' /proc/meminfo",
  "printf '%s\\n' '==FAILED=='; systemctl --failed --no-legend --plain 2>/dev/null | head -n 50",
  "printf '%s\\n' '==TIMERS=='; systemctl list-timers --all --no-legend --no-pager 2>/dev/null | awk '{print $(NF-1)}' | grep -E '\\.timer$' | head -n 50",
  "printf '%s\\n' '==SOCKETS=='; systemctl list-units --type=socket --state=active --no-legend --no-pager 2>/dev/null | head -n 50",
  "printf '%s\\n' '==LSBLK=='; lsblk -J -o NAME,SIZE,TYPE,MOUNTPOINT,FSTYPE 2>/dev/null || true",
  "printf '%s\\n' '==PVS=='; command -v pvs >/dev/null 2>&1 && pvs --noheadings 2>/dev/null | head -n 50 || true",
  "printf '%s\\n' '==VGS=='; command -v vgs >/dev/null 2>&1 && vgs --noheadings 2>/dev/null | head -n 50 || true",
  "printf '%s\\n' '==LVS=='; command -v lvs >/dev/null 2>&1 && lvs --noheadings 2>/dev/null | head -n 50 || true",
  "printf '%s\\n' '==MDSTAT=='; cat /proc/mdstat 2>/dev/null | head -n 50 || true",
  "printf '%s\\n' '==SMART=='; command -v smartctl >/dev/null 2>&1 && echo yes || echo no",
  "printf '%s\\n' '==INODES=='; df -Pi 2>/dev/null | head -n 200 || true",
  "printf '%s\\n' '==LINKS=='; ip -o link show 2>/dev/null | head -n 100 || true",
  "printf '%s\\n' '==ROUTES=='; ip route show default 2>/dev/null | head -n 5 || true",
  "printf '%s\\n' '==FWBACKENDS=='; for c in ufw firewall-cmd nft iptables; do command -v $c >/dev/null 2>&1 && printf '%s ' $c; done; echo",
  "printf '%s\\n' '==SELINUX=='; if command -v getenforce >/dev/null 2>&1; then getenforce; elif [ -f /sys/fs/selinux/enforce ]; then cat /sys/fs/selinux/enforce; else echo unavailable; fi",
  "printf '%s\\n' '==APPARMOR=='; if command -v aa-status >/dev/null 2>&1; then aa-status --enabled 2>/dev/null && echo enabled || echo disabled; else echo unavailable; fi",
  "printf '%s\\n' '==UIDZERO=='; awk -F: '$3==0{print $1}' /etc/passwd",
  "printf '%s\\n' '==SUDOGROUP=='; getent group sudo wheel admin 2>/dev/null | awk -F: '{print $1\":\"$4}'",
  "printf '%s\\n' '==WHO=='; who 2>/dev/null | head -n 20 || true",
  "printf '%s\\n' '==LAST=='; last -n 10 2>/dev/null | head -n 10 || true",
  "printf '%s\\n' '==KERNELS=='; ls /boot/vmlinuz-* 2>/dev/null | xargs -n1 basename 2>/dev/null | head -n 20 || true",
  "printf '%s\\n' '==CONTAINER_VERSIONS=='; for c in docker podman; do if command -v $c >/dev/null 2>&1; then printf '%s:' $c; ($c --version 2>/dev/null | head -n 1); fi; done",
  "printf '%s\\n' '==CONTAINER_STATES=='; for s in docker podman; do if command -v $s >/dev/null 2>&1; then printf '%s:' $s; (systemctl is-active $s 2>/dev/null | head -n 1 || true); fi; done",
].join("; ");

export function emptyLinuxSystemInventory(): LinuxSystemInventory {
  return emptyInventory(false);
}

function emptyInventory(supported = true): LinuxSystemInventory {
  return {
    supported,
    system: { hostname: null, osId: null, osVersion: null, osPretty: null, kernel: null, architecture: null, virtualization: null, bootTime: null, uptime: null, timezone: null, locale: null, packageManagers: [], initSystem: null },
    resources: { cpuModel: null, cpuCount: null, loadAverage: null, memoryTotalKb: null, memoryAvailableKb: null, swapTotalKb: null, swapFreeKb: null },
    systemd: { failedUnits: [], timers: [], sockets: [] },
    storage: { blockDevices: [], lvm: { pvs: [], vgs: [], lvs: [] }, raid: [], smartAvailable: false, inodes: [] },
    network: { links: [], defaultRoute: null, firewallBackends: [] },
    security: { selinux: { available: false, mode: null }, apparmor: { available: false, enabled: null }, uidZeroUsers: [], sudoGroupMembers: [], activeSessions: [], lastLogins: [] },
    packages: { kernelPackages: [] },
    containers: [],
  };
}

export function parseLinuxSystemInventory(raw: string): LinuxSystemInventory {
  const inventory = emptyInventory();
  const sections = new Map<string, string[]>();
  let current: string | null = null;
  for (const line of raw.split(/\r?\n/)) {
    const marker = /^==([A-Z_]+)==$/.exec(line.trim());
    if (marker?.[1]) {
      current = marker[1];
      sections.set(current, []);
      continue;
    }
    if (current) sections.get(current)?.push(line);
  }
  const text = (name: string) => (sections.get(name) ?? []).map((line) => line.trim()).filter(Boolean);
  const first = (name: string) => text(name)[0] ?? null;
  const int = (value: string | null) => value && /^\d+$/.test(value) ? Number(value) : null;

  inventory.system.hostname = first("HOSTNAME");
  for (const line of text("OS_RELEASE")) {
    const match = /^(ID|VERSION_ID|PRETTY_NAME)="?([^"]*)"?$/.exec(line);
    if (!match) continue;
    if (match[1] === "ID") inventory.system.osId = match[2] ?? null;
    if (match[1] === "VERSION_ID") inventory.system.osVersion = match[2] ?? null;
    if (match[1] === "PRETTY_NAME") inventory.system.osPretty = match[2] ?? null;
  }
  inventory.system.kernel = first("KERNEL");
  inventory.system.architecture = first("ARCH");
  inventory.system.virtualization = first("VIRT");
  inventory.system.bootTime = first("BOOT");
  inventory.system.uptime = first("UPTIME");
  inventory.system.timezone = first("TZ");
  inventory.system.locale = first("LOCALE");
  inventory.system.packageManagers = (sections.get("PKGMGR") ?? []).join(" ").split(/\s+/).filter(Boolean);
  inventory.system.initSystem = (text("FAILED").length > 0 || sections.has("TIMERS")) ? "systemd" : null;

  inventory.resources.cpuModel = first("CPU");
  inventory.resources.cpuCount = int(first("CPUCOUNT"));
  inventory.resources.loadAverage = first("LOAD");
  for (const line of text("MEMINFO")) {
    const [key, value] = line.split(/\s+/);
    const numeric = int(value ?? null);
    if (key === "MemTotal:") inventory.resources.memoryTotalKb = numeric;
    if (key === "MemAvailable:") inventory.resources.memoryAvailableKb = numeric;
    if (key === "SwapTotal:") inventory.resources.swapTotalKb = numeric;
    if (key === "SwapFree:") inventory.resources.swapFreeKb = numeric;
  }

  const unitNames = (name: string) => text(name).map((line) => line.replace(/^[●*]\s*/, "").split(/\s+/)[0] ?? "").filter(Boolean);
  inventory.systemd.failedUnits = unitNames("FAILED").slice(0, 50);
  inventory.systemd.timers = unitNames("TIMERS").slice(0, 50);
  inventory.systemd.sockets = unitNames("SOCKETS").slice(0, 50);

  try {
    const parsed = JSON.parse(text("LSBLK").join("\n") || "{}") as { blockdevices?: Array<Record<string, unknown>> };
    inventory.storage.blockDevices = (parsed.blockdevices ?? []).slice(0, 100).map((device) => ({
      name: String(device.name ?? ""),
      size: device.size === undefined || device.size === null ? null : String(device.size),
      type: device.type === undefined || device.type === null ? null : String(device.type),
      mountpoint: device.mountpoint === undefined || device.mountpoint === null ? null : String(device.mountpoint),
      fstype: device.fstype === undefined || device.fstype === null ? null : String(device.fstype),
    }));
  } catch {
    inventory.storage.blockDevices = [];
  }
  inventory.storage.lvm = { pvs: text("PVS").slice(0, 50), vgs: text("VGS").slice(0, 50), lvs: text("LVS").slice(0, 50) };
  inventory.storage.raid = text("MDSTAT").slice(0, 50);
  inventory.storage.smartAvailable = first("SMART") === "yes";
  inventory.storage.inodes = text("INODES").slice(1).map((line) => {
    const parts = line.split(/\s+/);
    return {
      filesystem: parts[0] ?? "",
      inodes: int(parts[1] ?? null),
      used: int(parts[2] ?? null),
      usePercent: parts[4] ?? null,
    };
  }).filter((entry) => entry.filesystem).slice(0, 100);

  for (const line of text("LINKS")) {
    const match = /^\d+:\s+([^:@]+)(?:@\S+)?:\s+<[^>]*>\s+mtu\s+(\d+).*?\bstate\s+(\S+).*?\blink\/\S+\s+([0-9a-fA-F:]{17})/.exec(line);
    if (!match) continue;
    inventory.network.links.push({ name: match[1] ?? "", mtu: int(match[2] ?? null), state: match[3] ?? null, mac: match[4] ?? null });
    if (inventory.network.links.length >= 100) break;
  }
  inventory.network.defaultRoute = first("ROUTES");
  inventory.network.firewallBackends = (sections.get("FWBACKENDS") ?? []).join(" ").split(/\s+/).filter(Boolean);

  const selinuxRaw = (first("SELINUX") ?? "").toLowerCase();
  inventory.security.selinux = {
    available: selinuxRaw !== "" && selinuxRaw !== "unavailable" && selinuxRaw !== "disabled",
    mode: selinuxRaw === "enforcing" ? "enforcing" : selinuxRaw === "permissive" ? "permissive" : selinuxRaw === "1" ? "enforcing" : selinuxRaw === "0" ? "permissive" : null,
  };
  const apparmorRaw = (first("APPARMOR") ?? "").toLowerCase();
  inventory.security.apparmor = {
    available: apparmorRaw !== "" && apparmorRaw !== "unavailable",
    enabled: apparmorRaw === "enabled" ? true : apparmorRaw === "disabled" ? false : null,
  };
  inventory.security.uidZeroUsers = text("UIDZERO").map((line) => line.split(":")[0] ?? "").filter(Boolean).slice(0, 20);
  inventory.security.sudoGroupMembers = text("SUDOGROUP").slice(0, 20);
  inventory.security.activeSessions = text("WHO").slice(0, 20);
  inventory.security.lastLogins = text("LAST").slice(0, 10);
  inventory.packages.kernelPackages = text("KERNELS").slice(0, 20);

  const versions = new Map<string, string>();
  for (const line of text("CONTAINER_VERSIONS")) {
    const index = line.indexOf(":");
    if (index > 0) versions.set(line.slice(0, index), line.slice(index + 1).trim());
  }
  const states = new Map<string, string>();
  for (const line of text("CONTAINER_STATES")) {
    const index = line.indexOf(":");
    if (index > 0) states.set(line.slice(0, index), line.slice(index + 1).trim());
  }
  for (const name of ["docker", "podman"]) {
    if (!versions.has(name)) continue;
    const state = states.get(name) ?? "";
    inventory.containers.push({
      name,
      version: versions.get(name) || null,
      active: state === "active" ? true : state && state !== "unknown" ? false : null,
    });
  }
  return inventory;
}
