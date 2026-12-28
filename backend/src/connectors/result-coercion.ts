/** Coerciones compartidas para normalizar respuestas de PowerShell/WinRM. */

export function asObject<T>(value: unknown, fallback: T): T {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as T : fallback;
}

export function asArray<T>(value: unknown): T[] {
  if (Array.isArray(value)) return value as T[];
  return value === null || value === undefined ? [] : [value as T];
}

export function asBool(value: unknown): boolean {
  if (value === true) return true;
  if (typeof value === "number") return value === 1;
  if (typeof value === "string") {
    const normalized = value.trim().toLowerCase();
    return normalized === "true" || normalized === "1";
  }
  return false;
}

export function isConfirmedTrue(value: unknown): boolean {
  if (value === true) return true;
  if (typeof value === "string") return value.trim().toLowerCase() === "true";
  if (Array.isArray(value)) return value.some(isConfirmedTrue);
  if (value && typeof value === "object" && "value" in value) {
    return isConfirmedTrue((value as { value?: unknown }).value);
  }
  return false;
}

export function textOrNull(value: unknown, maxLength?: number): string | null {
  if (value === null || value === undefined || value === "") return null;
  const text = String(value);
  return maxLength === undefined ? text : text.slice(0, maxLength);
}
