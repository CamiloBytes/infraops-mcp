import { createHash } from "node:crypto";
import { z } from "zod";
import { config } from "../config.js";
import type { RegisteredOperation } from "./controlled-operation.js";

export interface OperationMetadata {
  paramsSchema: Record<string, unknown>;
  warnings: string[];
  examples: Record<string, unknown>[];
  requiredApprovals: number;
  maxOutputBytes: number;
  idempotent: boolean;
}

function clampApprovals(value: number): number {
  if (!Number.isInteger(value)) return 1;
  return Math.max(1, Math.min(5, value));
}

export function operationRequiredApprovals(
  operation: Pick<RegisteredOperation, "risk" | "requiredApprovals">,
): number {
  if (operation.requiredApprovals !== undefined) return clampApprovals(operation.requiredApprovals);
  return operation.risk === "change_critical" ? clampApprovals(config.operationCriticalApprovals) : 1;
}

export function operationWarnings(operation: Pick<RegisteredOperation, "risk" | "requiresApproval" | "supportsRollback" | "secretParams" | "timeoutMs" | "warnings">): string[] {
  const warnings = new Set<string>(operation.warnings ?? []);
  if (operation.requiresApproval) warnings.add("Requiere aprobación de otra persona antes de ejecutarse.");
  if (operation.risk === "change_critical") warnings.add("Operación crítica: revisa el impacto y el plan antes de aprobar.");
  if (!operation.supportsRollback) warnings.add("Sin rollback automático: revisa el estado antes de aprobar.");
  if (operation.secretParams?.length) warnings.add("Incluye parámetros secretos: se cifran en reposo y se redactan en la API.");
  if (operation.timeoutMs >= 60_000) warnings.add(`Puede tardar hasta ${Math.round(operation.timeoutMs / 1000)} s.`);
  return [...warnings];
}

function examplePassword(property: Record<string, unknown>): string {
  const maxLength = typeof property.maxLength === "number" ? property.maxLength : 128;
  const minLength = typeof property.minLength === "number" ? property.minLength : 1;
  const base = maxLength >= 16 ? "ExamplePassw0rd!" : "Example1";
  if (base.length >= minLength) return base;
  return "X".repeat(Math.min(maxLength, minLength));
}

function exampleString(property: Record<string, unknown>): string {
  if (property.writeOnly === true || property.format === "password") return examplePassword(property);
  const pattern = typeof property.pattern === "string" ? property.pattern : "";
  if (/KB/i.test(pattern)) return "KB5031234";
  if (/\[0-9A-Fa-f\]\{40\}|\[0-9A-F\]\{40\}/.test(pattern)) return "A".repeat(40);
  if (/\\\.service/.test(pattern)) return "nginx.service";
  if (/\[0-9a-f\]\{8\}/i.test(pattern) || pattern.includes("uuid")) return "00000000-0000-4000-8000-000000000000";
  if (/\[01\]\\d\|2-3/.test(pattern)) return "12:00";
  if (pattern.includes("\\\\") && pattern.endsWith("\\.exe$")) return "C:\\Windows\\System32\\notepad.exe";
  if (pattern.includes("[A-Za-z0-9+/=")) return "A".repeat(100);
  if (pattern.includes("[0-7]")) return "0755";
  if (pattern.includes("\\d")) return "1";
  if (pattern.includes("[A-Za-z]:")) return "C:";
  return "ejemplo";
}

function exampleFromProperty(property: Record<string, unknown>): unknown {
  if (Array.isArray(property.enum) && property.enum.length > 0) return property.enum[0];
  if (property.default !== undefined) return property.default;
  const type = property.type;
  if (type === "boolean") return true;
  if (type === "integer" || type === "number") {
    return typeof property.minimum === "number" ? property.minimum : 1;
  }
  if (type === "array") {
    const items = (property.items && typeof property.items === "object" ? property.items : { type: "string" }) as Record<string, unknown>;
    const minItems = typeof property.minItems === "number" && property.minItems > 1 ? Math.min(property.minItems, 5) : 1;
    const item = exampleFromProperty(items);
    return Array.from({ length: minItems }, () => item);
  }
  if (type === "string") return exampleString(property);
  if (type === "object" && property.properties && typeof property.properties === "object") {
    return buildExampleFromSchema(property);
  }
  return null;
}

export function buildExampleFromSchema(schema: Record<string, unknown>): Record<string, unknown> {
  const properties = schema.properties && typeof schema.properties === "object" && !Array.isArray(schema.properties)
    ? schema.properties as Record<string, Record<string, unknown>>
    : {};
  const example: Record<string, unknown> = {};
  for (const [name, property] of Object.entries(properties)) {
    example[name] = exampleFromProperty(property ?? {});
  }
  return example;
}

export function operationMetadata(operation: RegisteredOperation): OperationMetadata {
  const paramsSchema = z.toJSONSchema(operation.schema) as Record<string, unknown>;
  const examples = operation.examples?.length
    ? operation.examples.map((example) => ({ ...example }))
    : [buildExampleFromSchema(paramsSchema)];
  return {
    paramsSchema,
    warnings: operationWarnings(operation),
    examples,
    requiredApprovals: operationRequiredApprovals(operation),
    maxOutputBytes: operation.maxOutputBytes,
    idempotent: operation.idempotent,
  };
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((item) => canonicalize(item));
  if (value && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) sorted[key] = canonicalize(record[key]);
    return sorted;
  }
  return value;
}

export function computeOperationCatalogIntegrity(catalog: readonly RegisteredOperation[]): { algorithm: "sha256"; digest: string } {
  const entries = catalog.map((operation) => {
    const metadata = operationMetadata(operation);
    return {
      id: operation.id,
      version: operation.version,
      title: operation.title,
      description: operation.description,
      os: operation.os,
      connector: operation.connector,
      permission: operation.permission,
      approvalPermission: operation.approvalPermission,
      risk: operation.risk,
      requiresApproval: operation.requiresApproval,
      supportsDryRun: operation.supportsDryRun,
      timeoutMs: operation.timeoutMs,
      maxAttempts: operation.maxAttempts,
      supportsRollback: operation.supportsRollback,
      requiredApprovals: metadata.requiredApprovals,
      maxOutputBytes: metadata.maxOutputBytes,
      idempotent: metadata.idempotent,
      warnings: metadata.warnings,
      examples: metadata.examples,
      paramsSchema: metadata.paramsSchema,
    };
  }).sort((left, right) => left.id.localeCompare(right.id));
  const digest = createHash("sha256").update(JSON.stringify(canonicalize(entries))).digest("hex");
  return { algorithm: "sha256", digest };
}
