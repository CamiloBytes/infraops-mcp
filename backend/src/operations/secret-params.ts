import { decryptSecret, encryptSecret } from "../crypto.js";

const SECRET_PREFIX = "enc:v1:";
export const REDACTED_SECRET = "[redacted]";

function isSecretParams(fields: readonly string[] | undefined): fields is readonly string[] {
  return Array.isArray(fields) && fields.length > 0;
}

/**
 * Cifra los campos secretos antes de persistir los parámetros de una operación.
 * Los valores ya cifrados no se vuelven a cifrar.
 */
export function protectOperationParams(
  secretFields: readonly string[] | undefined,
  params: Record<string, unknown>,
): Record<string, unknown> {
  if (!isSecretParams(secretFields)) return params;
  const copy = { ...params };
  for (const field of secretFields) {
    const value = copy[field];
    if (typeof value === "string" && !value.startsWith(SECRET_PREFIX)) {
      copy[field] = `${SECRET_PREFIX}${encryptSecret(value)}`;
    }
  }
  return copy;
}

/**
 * Descifra los campos secretos antes de ejecutar o reintentar una operación.
 */
export function revealOperationParams(
  secretFields: readonly string[] | undefined,
  params: Record<string, unknown>,
): Record<string, unknown> {
  if (!isSecretParams(secretFields)) return params;
  const copy = { ...params };
  for (const field of secretFields) {
    const value = copy[field];
    if (typeof value === "string" && value.startsWith(SECRET_PREFIX)) {
      copy[field] = decryptSecret(value.slice(SECRET_PREFIX.length));
    }
  }
  return copy;
}

/**
 * Sustituye los campos secretos por un marcador antes de exponer parámetros en la API.
 */
export function redactOperationParamsJson(
  secretFields: readonly string[] | undefined,
  paramsJson: string,
): string {
  if (!isSecretParams(secretFields)) return paramsJson;
  let parsed: unknown;
  try {
    parsed = JSON.parse(paramsJson);
  } catch {
    return paramsJson;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return paramsJson;
  const record = { ...(parsed as Record<string, unknown>) };
  let changed = false;
  for (const field of secretFields) {
    if (Object.prototype.hasOwnProperty.call(record, field)) {
      record[field] = REDACTED_SECRET;
      changed = true;
    }
  }
  return changed ? JSON.stringify(record) : paramsJson;
}
