import type { LinuxSecurityInventory } from "../interfaces/server-connector.js";

export const linuxSelinuxBooleans = [
  "httpd_can_network_connect",
  "httpd_can_network_relay",
  "httpd_read_user_content",
  "httpd_enable_homedirs",
  "httpd_use_nfs",
  "httpd_use_cifs",
  "ssh_sysadm_login",
  "ftpd_full_access",
  "samba_export_all_ro",
  "samba_export_all_rw",
  "nfs_export_all_ro",
  "nfs_export_all_rw",
  "use_nfs_home_dirs",
  "use_samba_home_dirs",
] as const;

export function isAllowedLinuxSelinuxBoolean(name: string): boolean {
  return (linuxSelinuxBooleans as readonly string[]).includes(name);
}

export const LINUX_SECURITY_INVENTORY_COMMAND = "sudo -n /usr/local/sbin/infraops-security-helper inventory 2>/dev/null || true";

export function emptyLinuxSecurityInventory(supported = true): LinuxSecurityInventory {
  return {
    supported,
    selinux: { available: false, mode: null, policy: null, booleans: [] },
    apparmor: { available: false, enabled: false, manageable: false, profiles: [] },
  };
}

export function parseLinuxSecurityInventory(raw: string): LinuxSecurityInventory {
  const inventory = emptyLinuxSecurityInventory(true);
  const booleans = new Map<string, boolean>();
  const profiles = new Map<string, "enforce" | "complain">();
  for (const line of raw.split(/\r?\n/)) {
    if (line.startsWith("SELINUX_AVAILABLE=")) {
      inventory.selinux.available = line.slice("SELINUX_AVAILABLE=".length).trim() === "1";
    } else if (line.startsWith("SELINUX_MODE=")) {
      const mode = line.slice("SELINUX_MODE=".length).trim();
      if (mode === "enforcing" || mode === "permissive" || mode === "disabled") inventory.selinux.mode = mode;
    } else if (line.startsWith("SELINUX_POLICY=")) {
      const policy = line.slice("SELINUX_POLICY=".length).trim();
      if (/^[A-Za-z0-9_.-]{1,64}$/.test(policy)) inventory.selinux.policy = policy;
    } else if (line.startsWith("SELINUX_BOOLEAN=")) {
      const match = /^(.{1,100})=(on|off)$/.exec(line.slice("SELINUX_BOOLEAN=".length).trim());
      if (match?.[1] && booleans.size < 100) booleans.set(match[1], match[2] === "on");
    } else if (line.startsWith("APPARMOR_AVAILABLE=")) {
      inventory.apparmor.available = line.slice("APPARMOR_AVAILABLE=".length).trim() === "1";
    } else if (line.startsWith("APPARMOR_ENABLED=")) {
      inventory.apparmor.enabled = line.slice("APPARMOR_ENABLED=".length).trim() === "1";
    } else if (line.startsWith("APPARMOR_MANAGEABLE=")) {
      inventory.apparmor.manageable = line.slice("APPARMOR_MANAGEABLE=".length).trim() === "1";
    } else if (line.startsWith("APPARMOR_PROFILE=")) {
      const match = /^(.{1,200})=(enforce|complain)$/.exec(line.slice("APPARMOR_PROFILE=".length).trim());
      if (match?.[1] && profiles.size < 200) profiles.set(match[1], match[2] as "enforce" | "complain");
    }
  }
  inventory.selinux.booleans = [...booleans.entries()].map(([name, enabled]) => ({ name, enabled })).sort((left, right) => left.name.localeCompare(right.name));
  inventory.apparmor.profiles = [...profiles.entries()].map(([name, mode]) => ({ name, mode })).sort((left, right) => left.name.localeCompare(right.name));
  return inventory;
}
