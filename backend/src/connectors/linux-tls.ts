import type { LinuxTlsListener } from "../interfaces/server-connector.js";

export const LINUX_TLS_LISTENERS_COMMAND = "ss -ltnp 2>/dev/null | grep -E ':(443|8443|9443)[[:space:]]' | head -n 50 || true";

export function parseLinuxTlsListeners(raw: string): LinuxTlsListener[] {
  const listeners: LinuxTlsListener[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const addressMatch = /\s(\S+):(\d+)\s/.exec(trimmed);
    const port = addressMatch?.[2] ? Number(addressMatch[2]) : null;
    if (!addressMatch || port === null || ![443, 8443, 9443].includes(port)) continue;
    const process = /users:\(\("([^"]+)"/.exec(trimmed)?.[1] ?? null;
    if (listeners.length < 50) listeners.push({ address: addressMatch[1] ?? null, port, process });
  }
  return listeners;
}
