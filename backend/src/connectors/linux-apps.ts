import type { LinuxAppServiceName, LinuxAppServiceState, LinuxAppsInventory } from "../interfaces/server-connector.js";

export const LINUX_APPS_HELPER = "/usr/local/sbin/infraops-app-helper";
export const LINUX_APPS_INVENTORY_COMMAND = [
  "for svc in php-fpm postgresql mysql mariadb redis-server; do",
  "case \"$svc\" in",
  "php-fpm) unit=\"$(systemctl list-unit-files --type=service --no-legend --no-pager 2>/dev/null | awk '$1 ~ /^php[0-9.]+-fpm\\.service$/ {print $1; exit}')\";;",
  "*) unit=\"${svc}.service\";;",
  "esac",
  "if [ -n \"$unit\" ] && systemctl cat \"$unit\" >/dev/null 2>&1; then installed=1; else installed=0; fi",
  "active=0; [ \"$installed\" = \"1\" ] && systemctl is-active --quiet \"$unit\" 2>/dev/null && active=1",
  "version=''; case \"$svc\" in php-fpm) version=\"$(php -v 2>/dev/null | head -n 1 | cut -c1-120 || true)\";; postgresql) version=\"$(psql --version 2>/dev/null | cut -c1-120 || true)\";; mysql|mariadb) version=\"$(mysql --version 2>/dev/null | cut -c1-120 || true)\";; redis-server) version=\"$(redis-server --version 2>/dev/null | cut -c1-120 || true)\";; esac",
  "echo \"APP=${svc}|${installed}|${active}|${unit}|${version}\"",
  "done",
].join("\n");

const names: LinuxAppServiceName[] = ["php-fpm", "postgresql", "mysql", "mariadb", "redis-server"];

export function emptyLinuxAppsInventory(supported = true): LinuxAppsInventory {
  return {
    supported,
    services: names.map((service) => ({ service, installed: false, unit: null, active: false, version: null })),
  };
}

export function parseLinuxAppsInventory(raw: string): LinuxAppsInventory {
  const inventory = emptyLinuxAppsInventory(true);
  const byName = new Map(inventory.services.map((item) => [item.service, item]));
  for (const line of raw.split(/\r?\n/)) {
    if (!line.startsWith("APP=")) continue;
    const [service, installed, active, unit, ...rest] = line.slice(4).split("|");
    if (!service || !names.includes(service as LinuxAppServiceName)) continue;
    const target = byName.get(service as LinuxAppServiceName);
    if (!target) continue;
    target.installed = installed === "1";
    target.active = active === "1";
    target.unit = unit && unit !== "" ? unit : null;
    target.version = rest.join("|").trim().slice(0, 160) || null;
  }
  return inventory;
}

export function parseLinuxAppServiceState(raw: string, service: LinuxAppServiceName): LinuxAppServiceState {
  const line = raw.split(/\r?\n/).find((item) => item.startsWith("APP="));
  const parsed = parseLinuxAppsInventory(line ? `${line}\n` : "");
  return parsed.services.find((item) => item.service === service) ?? { service, installed: false, unit: null, active: false, version: null };
}
