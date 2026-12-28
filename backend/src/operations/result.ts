import {
  DEFAULT_OPERATION_MAX_OUTPUT_BYTES,
  normalizeMaxOutputBytes,
} from "./controlled-operation.js";

function byteLength(value: string): number {
  return Buffer.byteLength(value, "utf8");
}

function truncateText(value: unknown, maxLength: number): string | undefined {
  if (typeof value !== "string") return undefined;
  if (value.length <= maxLength) return value;
  return `${value.slice(0, Math.max(0, maxLength - 1))}…`;
}

function scalarValue(value: unknown): unknown {
  if (typeof value === "string") return value.length > 160 ? `${value.slice(0, 159)}…` : value;
  if (typeof value === "boolean" || typeof value === "number" || value === null) return value;
  return undefined;
}

/**
 * Serializa un resultado de operación con un límite duro de bytes UTF-8.
 * Si el resultado completo excede maxOutputBytes, conserva los campos
 * estructurados mínimos (estado, resumen, objetivo, cambios escalares y
 * referencia de auditoría) y marca truncated=true.
 */
export function serializeOperationResult(
  payload: Record<string, unknown>,
  maxOutputBytes = DEFAULT_OPERATION_MAX_OUTPUT_BYTES,
): string {
  const limit = normalizeMaxOutputBytes(maxOutputBytes);
  const full = JSON.stringify({ ...payload, truncated: false });
  if (byteLength(full) <= limit) return full;

  const candidate = (compact: boolean): Record<string, unknown> => {
    const result: Record<string, unknown> = {
      operationId: payload.operationId,
      auditRef: payload.auditRef,
      status: payload.status,
      summary: truncateText(payload.summary, compact ? 64 : 160),
      target: truncateText(payload.target, compact ? 64 : 160),
      truncated: true,
      outputLimitBytes: limit,
    };
    if (typeof payload.verified === "boolean") result.verified = payload.verified;
    if (typeof payload.error === "string") result.error = truncateText(payload.error, compact ? 80 : 160);
    if (typeof payload.errorDetail === "string") result.errorDetail = truncateText(payload.errorDetail, compact ? 80 : 200);
    if (typeof payload.rollback === "string") result.rollback = payload.rollback;
    for (const field of ["before", "requested", "observed"] as const) {
      if (!compact || field === "before" || field === "requested") {
        const value = scalarValue(payload[field]);
        if (value !== undefined) result[field] = value;
      }
    }
    const changes: Record<string, unknown> = {};
    for (const field of ["before", "requested", "observed"] as const) {
      const value = scalarValue((payload.changes as Record<string, unknown> | undefined)?.[field] ?? payload[field]);
      if (value !== undefined && !compact) changes[field] = value;
    }
    if (Object.keys(changes).length > 0) result.changes = changes;
    return result;
  };

  for (const compact of [false, true]) {
    const serialized = JSON.stringify(candidate(compact));
    if (byteLength(serialized) <= limit) return serialized;
  }
  const fallback = JSON.stringify({
    operationId: truncateText(payload.operationId, 120),
    auditRef: truncateText(payload.auditRef, 120),
    status: typeof payload.status === "string" ? payload.status : "unknown",
    truncated: true,
    outputLimitBytes: limit,
  });
  return byteLength(fallback) <= limit ? fallback : JSON.stringify({ status: "truncated", truncated: true, outputLimitBytes: limit });
}
