import type { LinuxJournaldRetentionState, LinuxLogInventory } from "../interfaces/server-connector.js";

export const LINUX_LOG_HELPER = "/usr/local/sbin/infraops-log-helper";
export const LINUX_LOG_INVENTORY_COMMAND = [
  "printf '==JOURNAL==\\n'",
  "systemctl is-active systemd-journald 2>/dev/null || true",
  "command -v journalctl >/dev/null 2>&1 && echo JOURNALCTL=1 || echo JOURNALCTL=0",
  "journalctl --disk-usage 2>/dev/null | head -n 1 || true",
  "grep -hE '^(Storage|SystemMaxUse|MaxRetentionSec)=' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf 2>/dev/null | head -n 20 || true",
  "printf '==RSYSLOG==\\n'",
  "command -v rsyslogd >/dev/null 2>&1 && echo RSYSLOG_BIN=1 || echo RSYSLOG_BIN=0",
  "systemctl is-active rsyslog 2>/dev/null || true",
  "test -f /etc/rsyslog.conf && echo RSYSLOG_CONF=1 || echo RSYSLOG_CONF=0",
  "printf '==FILES==\\n'",
  "for f in /var/log/syslog /var/log/messages /var/log/auth.log /var/log/secure /var/log/nginx/access.log /var/log/nginx/error.log /var/log/apache2/access.log /var/log/apache2/error.log; do stat -c '%n|%s|%y' \"$f\" 2>/dev/null || echo \"$f|missing\"; done",
].join("; ");

export function parseLinuxLogInventory(raw: string): LinuxLogInventory {
  const inventory: LinuxLogInventory = {
    supported: true,
    journald: { available: false, active: false, diskUsage: null, storage: null, systemMaxUse: null, maxRetention: null },
    rsyslog: { available: false, active: false, configPresent: false },
    files: [],
  };
  let section = "";
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed === "==JOURNAL==" || trimmed === "==RSYSLOG==" || trimmed === "==FILES==") {
      section = trimmed.slice(2, -2);
      continue;
    }
    if (!trimmed) continue;
    if (section === "JOURNAL") {
      if (trimmed === "active") inventory.journald.active = true;
      else if (trimmed === "JOURNALCTL=1") inventory.journald.available = true;
      else if (/^Archived and active journals take up /.test(trimmed)) inventory.journald.diskUsage = trimmed.slice(0, 200);
      else if (trimmed.startsWith("Storage=")) inventory.journald.storage = trimmed.slice(8, 80);
      else if (trimmed.startsWith("SystemMaxUse=")) inventory.journald.systemMaxUse = trimmed.slice(13, 80);
      else if (trimmed.startsWith("MaxRetentionSec=")) inventory.journald.maxRetention = trimmed.slice(16, 80);
    } else if (section === "RSYSLOG") {
      if (trimmed === "RSYSLOG_BIN=1") inventory.rsyslog.available = true;
      if (trimmed === "active") inventory.rsyslog.active = true;
      if (trimmed === "RSYSLOG_CONF=1") inventory.rsyslog.configPresent = true;
    } else if (section === "FILES") {
      const [path, value, ...rest] = trimmed.split("|");
      if (!path?.startsWith("/var/log/") || inventory.files.length >= 50) continue;
      if (value === "missing") inventory.files.push({ path, exists: false, sizeBytes: null, modifiedAt: null });
      else {
        const size = Number(value);
        inventory.files.push({ path, exists: true, sizeBytes: Number.isSafeInteger(size) && size >= 0 ? size : null, modifiedAt: rest.join("|").slice(0, 64) || null });
      }
    }
  }
  return inventory;
}

export function parseLinuxJournaldRetentionState(raw: string): LinuxJournaldRetentionState {
  const [available, present, encoded] = (raw.trim().split(/\r?\n/).pop() ?? "").split("|");
  if (present !== "1") return { available: available === "1", present: false, content: null };
  let content = "";
  try { content = Buffer.from(encoded ?? "", "base64").toString("utf8"); } catch { content = ""; }
  return { available: available === "1", present: true, content };
}
