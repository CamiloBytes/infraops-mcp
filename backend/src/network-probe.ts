import { isIP } from "node:net";

export type NetworkProbeMode = "ping" | "dns" | "tcp" | "traceroute";

export interface ValidatedNetworkProbe {
  mode: NetworkProbeMode;
  target: string;
  port: number | null;
}

const hostnamePattern = /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$/;

/** Valida un destino de diagnóstico de red: IP o hostname, sin opciones ni metacaracteres. */
export function validateNetworkProbeTarget(value: unknown): string {
  const target = typeof value === "string" ? value.trim() : "";
  if (!target || target.length > 253 || target.startsWith("-") || /[\s\u0000-\u001f\u007f"'`$;&|<>(){}[\]\\]/.test(target)) {
    throw new Error("El destino de red no es válido");
  }
  if (isIP(target) === 0 && !hostnamePattern.test(target)) throw new Error("El destino de red no es válido");
  return target;
}

/** Valida modo, destino y puerto (solo permitido para TCP). Lanza errores con mensajes seguros. */
export function validateNetworkProbe(input: { mode?: unknown; target?: unknown; port?: unknown }): ValidatedNetworkProbe {
  const mode = input.mode;
  if (mode !== "ping" && mode !== "dns" && mode !== "tcp" && mode !== "traceroute") throw new Error("El modo de diagnóstico de red no es válido");
  const target = validateNetworkProbeTarget(input.target);
  let port: number | null = null;
  if (mode === "tcp") {
    if (typeof input.port !== "number" || !Number.isInteger(input.port) || input.port < 1 || input.port > 65535) {
      throw new Error("El puerto TCP debe ser un entero entre 1 y 65535");
    }
    port = input.port;
  } else if (input.port !== undefined) {
    throw new Error("Solo la comprobación TCP acepta un puerto");
  }
  return { mode, target, port };
}
