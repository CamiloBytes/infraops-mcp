import type { z } from "zod";
import type { ServerOperationConnector } from "../interfaces/server-connector.js";
import type { ServerCredentials, ServerRecord } from "../types/domain.js";

export type OperationStateValue = string | boolean;

export interface OperationState {
  value: OperationStateValue;
  target: string;
  snapshot?: unknown;
}

export interface OperationContext {
  connector: ServerOperationConnector;
  server: ServerRecord;
  credentials: ServerCredentials;
  params: Record<string, unknown>;
}

export interface OperationApplyOptions {
  revert: boolean;
  snapshot?: unknown;
}

export type OperationConnectorMethod = keyof ServerOperationConnector;

/**
 * Error de regla de negocio de una operación controlada. El orquestador lo
 * traduce a validación en la fase de solicitud y a fallo de ejecución en la
 * fase de aplicación.
 */
export class OperationPreconditionError extends Error {}

export function failPrecondition(message: string): never {
  throw new OperationPreconditionError(message);
}

export interface ControlledOperation {
  id: string;
  version: number;
  title: string;
  description: string;
  os: "windows" | "linux";
  connector: "winrm" | "ssh";
  permission: string;
  approvalPermission: string;
  risk: "change_reversible" | "change_critical";
  requiresApproval: boolean;
  supportsDryRun: boolean;
  timeoutMs: number;
  maxAttempts: number;
  supportsRollback: boolean;
  schema: z.ZodType;
  summarize: (params: never) => string;
  connectorMethods: readonly OperationConnectorMethod[];
  normalizeParams?: (params: Record<string, unknown>) => Record<string, unknown>;
  readState: (context: OperationContext) => Promise<OperationState>;
  requestedValue: (params: Record<string, unknown>, currentValue?: OperationStateValue) => OperationStateValue;
  validateState?: (state: OperationState, context: OperationContext) => void;
  apply: (context: OperationContext, value: OperationStateValue, options: OperationApplyOptions) => Promise<void>;
  resultExtras?: (state: OperationState) => Record<string, unknown>;
}

export type ParsedOperationParams =
  | { success: true; params: Record<string, unknown> }
  | { success: false; message: string };

export function parseControlledOperationParams(
  definition: Pick<ControlledOperation, "schema" | "normalizeParams">,
  input: unknown,
): ParsedOperationParams {
  const parsed = definition.schema.safeParse(input ?? {});
  if (!parsed.success) {
    return { success: false, message: parsed.error.issues[0]?.message ?? "Parámetros de operación no válidos" };
  }
  const params = parsed.data as Record<string, unknown>;
  return { success: true, params: definition.normalizeParams ? definition.normalizeParams(params) : params };
}
