import type { LinuxNetplanState, LinuxNetworkDnsState, LinuxNetworkInventory, LinuxNetworkRouteState, LinuxNetworkTopologyState } from "../interfaces/server-connector.js";

export const LINUX_NETWORK_HELPER = "/usr/local/sbin/infraops-network-helper";
export const LINUX_NETWORK_INVENTORY_COMMAND = [
  "printf '==LINK==\\n'",
  "ip -d -o link show 2>/dev/null | head -n 100",
  "printf '==ADDR==\\n'",
  "ip -o -4 addr show 2>/dev/null | head -n 100",
  "printf '==ROUTE==\\n'",
  "ip route show 2>/dev/null | head -n 100",
  "printf '==DNS==\\n'",
  "cat /etc/resolv.conf 2>/dev/null | head -n 50",
  "printf '==PROVIDER==\\n'",
  "for c in netplan nmcli; do command -v $c >/dev/null 2>&1 && echo HAVE:$c; done",
  "systemctl is-active --quiet NetworkManager 2>/dev/null && echo NM_ACTIVE=1 || true",
  "systemctl is-active --quiet systemd-networkd 2>/dev/null && echo ND_ACTIVE=1 || true",
  "if [ -f /etc/network/interfaces ] && { command -v ifup >/dev/null 2>&1 || [ -x /usr/sbin/ifup ] || [ -x /sbin/ifup ]; }; then echo IFUPDOWN_PRESENT=1; fi",
].join("; ");

function parseLink(line: string): LinuxNetworkInventory["links"][number] | null {
  const match = /^\d+:\s+([^:@\s]+)(?:@[^:\s]+)?:\s+<[^>]*>.*?\bstate\s+(\S+)/.exec(line);
  if (!match?.[1]) return null;
  const name = match[1];
  const mac = /\blink\/ether\s+([0-9a-f:]{17})/i.exec(line)?.[1] ?? null;
  const kind = /\bbond\b/.test(line) ? "bond" : /\bvlan\b/.test(line) ? "vlan" : /\bbridge\b/.test(line) ? "bridge" : name === "lo" ? "loopback" : mac ? "ethernet" : "other";
  return { name, state: match[2] ?? null, mac, kind };
}

export function parseLinuxNetworkInventory(raw: string): LinuxNetworkInventory {
  const inventory: LinuxNetworkInventory = {
    supported: true,
    links: [],
    addresses: [],
    routes: [],
    dns: { servers: [], search: [] },
    providers: { netplan: false, networkManager: false, networkd: false, ifupdown: false },
  };
  let section = "";
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed === "==LINK==" || trimmed === "==ADDR==" || trimmed === "==ROUTE==" || trimmed === "==DNS==" || trimmed === "==PROVIDER==") {
      section = trimmed.slice(2, -2);
      continue;
    }
    if (!trimmed) continue;
    if (section === "LINK") {
      const link = parseLink(trimmed);
      if (link && inventory.links.length < 100) inventory.links.push(link);
    } else if (section === "ADDR") {
      const match = /^\d+:\s+(\S+)\s+inet\s+([0-9.]+)\/(\d+)/.exec(trimmed);
      if (match?.[1] && match[2] && match[3] && inventory.addresses.length < 200) inventory.addresses.push({ interface: match[1], address: match[2], cidr: Number(match[3]) });
    } else if (section === "ROUTE") {
      if (inventory.routes.length < 100) inventory.routes.push(trimmed.slice(0, 300));
    } else if (section === "DNS") {
      const match = /^(nameserver|search|domain)\s+(.+)$/i.exec(trimmed);
      if (!match) continue;
      const values = match[2]!.split(/\s+/).filter(Boolean);
      if (match[1]!.toLowerCase() === "nameserver") inventory.dns.servers.push(...values.slice(0, 3));
      else inventory.dns.search.push(...values.slice(0, 5));
    } else if (section === "PROVIDER") {
      if (trimmed === "HAVE:netplan") inventory.providers.netplan = true;
      if (trimmed === "HAVE:nmcli" || trimmed === "NM_ACTIVE=1") inventory.providers.networkManager = true;
      if (trimmed === "ND_ACTIVE=1") inventory.providers.networkd = true;
      if (trimmed === "IFUPDOWN_PRESENT=1") inventory.providers.ifupdown = true;
    }
  }
  inventory.dns.servers = [...new Set(inventory.dns.servers)].slice(0, 10);
  inventory.dns.search = [...new Set(inventory.dns.search)].slice(0, 10);
  return inventory;
}

export function parseLinuxNetplanState(raw: string): LinuxNetplanState {
  const [available, present, pending, encoded] = (raw.trim().split(/\r?\n/).pop() ?? "").split("|");
  if (present !== "1") return { available: available === "1", present: false, pending: pending === "1", content: null };
  let content = "";
  try { content = Buffer.from(encoded ?? "", "base64").toString("utf8"); } catch { content = ""; }
  return { available: available === "1", present: true, pending: pending === "1", content };
}

export function parseLinuxNetworkRouteState(raw: string): LinuxNetworkRouteState {
  const [available, present, encoded] = (raw.trim().split(/\r?\n/).pop() ?? "").split("|");
  if (present !== "1") return { available: available === "1", present: false, content: null };
  let content = "";
  try { content = Buffer.from(encoded ?? "", "base64").toString("utf8"); } catch { content = ""; }
  return { available: available === "1", present: true, content };
}

export function parseLinuxNetworkTopologyState(raw: string): LinuxNetworkTopologyState {
  const [available, exists, provider] = (raw.trim().split(/\r?\n/).pop() ?? "").split("|");
  const parsedProvider = provider === "networkmanager" || provider === "ifcfg" || provider === "ifupdown" ? provider : null;
  return { available: available === "1", exists: exists === "1", provider: parsedProvider };
}

export function parseLinuxNetworkDnsState(raw: string): LinuxNetworkDnsState {
  const [available, present, encoded] = (raw.trim().split(/\r?\n/).pop() ?? "").split("|");
  if (present !== "1") return { available: available === "1", present: false, content: null };
  let content = "";
  try { content = Buffer.from(encoded ?? "", "base64").toString("utf8"); } catch { content = ""; }
  return { available: available === "1", present: true, content };
}
