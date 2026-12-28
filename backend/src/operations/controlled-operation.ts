import type { z } from "zod";
import type { CapabilityConnector, ConnectorCapability, ServerConnector } from "../interfaces/server-connector.js";
import type { ServerCredentials, ServerRecord } from "../types/domain.js";

export type OperationStateValue = string | boolean;

export const DEFAULT_OPERATION_MAX_OUTPUT_BYTES = 16 * 1024;
export const MIN_OPERATION_MAX_OUTPUT_BYTES = 512;
export const MAX_OPERATION_MAX_OUTPUT_BYTES = 256 * 1024;

export function normalizeMaxOutputBytes(value: number | undefined): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return DEFAULT_OPERATION_MAX_OUTPUT_BYTES;
  return Math.max(MIN_OPERATION_MAX_OUTPUT_BYTES, Math.min(MAX_OPERATION_MAX_OUTPUT_BYTES, Math.trunc(value)));
}

export interface OperationState {
  value: OperationStateValue;
  target: string;
  snapshot?: unknown;
}

export interface OperationContext<C extends ConnectorCapability> {
  connector: CapabilityConnector<C>;
  server: ServerRecord;
  credentials: ServerCredentials;
  params: Record<string, unknown>;
}

export interface OperationRuntimeContext {
  connector: ServerConnector;
  server: ServerRecord;
  credentials: ServerCredentials;
  params: Record<string, unknown>;
}

export interface OperationApplyOptions {
  revert: boolean;
  snapshot?: unknown;
}

/**
 * Error de regla de negocio de una operación controlada. El orquestador lo
 * traduce a validación en la fase de solicitud y a fallo de ejecución en la
 * fase de aplicación.
 */
export class OperationPreconditionError extends Error {}

export function failPrecondition(message: string): never {
  throw new OperationPreconditionError(message);
}

export interface CapabilityOperationDefinition<Id extends string, C extends ConnectorCapability> {
  id: Id;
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
  maxOutputBytes?: number;
  idempotent?: boolean;
  schema: z.ZodType;
  summarize: (params: never) => string;
  connectorCapability: C;
  secretParams?: readonly string[];
  warnings?: readonly string[];
  examples?: readonly Record<string, unknown>[];
  requiredApprovals?: number;
  normalizeParams?: (params: Record<string, unknown>) => Record<string, unknown>;
  readState: (context: OperationContext<C>) => Promise<OperationState>;
  requestedValue: (params: Record<string, unknown>, currentValue?: OperationStateValue) => OperationStateValue;
  validateState?: (state: OperationState, context: OperationContext<C>) => void;
  apply: (context: OperationContext<C>, value: OperationStateValue, options: OperationApplyOptions) => Promise<void>;
  resultExtras?: (state: OperationState) => Record<string, unknown>;
}

export interface RegisteredOperation<Id extends string = string> {
  id: Id;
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
  maxOutputBytes: number;
  idempotent: boolean;
  schema: z.ZodType;
  summarize: (params: never) => string;
  connectorCapability: ConnectorCapability;
  secretParams?: readonly string[];
  warnings?: readonly string[];
  examples?: readonly Record<string, unknown>[];
  requiredApprovals?: number;
  normalizeParams?: (params: Record<string, unknown>) => Record<string, unknown>;
  readState: (context: OperationRuntimeContext) => Promise<OperationState>;
  requestedValue: (params: Record<string, unknown>, currentValue?: OperationStateValue) => OperationStateValue;
  validateState?: (state: OperationState, context: OperationRuntimeContext) => void;
  apply: (context: OperationRuntimeContext, value: OperationStateValue, options: OperationApplyOptions) => Promise<void>;
  resultExtras?: (state: OperationState) => Record<string, unknown>;
}

/**
 * Declara una operación controlada con su capability de conector fuertemente
 * tipada y la registra con una interface uniforme para el orquestador.
 */
export function defineOperation<Id extends string, C extends ConnectorCapability>(
  definition: CapabilityOperationDefinition<Id, C>,
): RegisteredOperation<Id> {
  const capabilityContext = (context: OperationRuntimeContext): OperationContext<C> => ({
    ...context,
    connector: context.connector as unknown as CapabilityConnector<C>,
  });
  const registered: RegisteredOperation<Id> = {
    id: definition.id,
    version: definition.version,
    title: definition.title,
    description: definition.description,
    os: definition.os,
    connector: definition.connector,
    permission: definition.permission,
    approvalPermission: definition.approvalPermission,
    risk: definition.risk,
    requiresApproval: definition.requiresApproval,
    supportsDryRun: definition.supportsDryRun,
    timeoutMs: definition.timeoutMs,
    maxAttempts: definition.maxAttempts,
    supportsRollback: definition.supportsRollback,
    maxOutputBytes: normalizeMaxOutputBytes(definition.maxOutputBytes),
    idempotent: definition.idempotent !== false,
    schema: definition.schema,
    summarize: definition.summarize,
    connectorCapability: definition.connectorCapability,
    ...(definition.secretParams ? { secretParams: definition.secretParams } : {}),
    ...(definition.warnings ? { warnings: definition.warnings } : {}),
    ...(definition.examples ? { examples: definition.examples } : {}),
    ...(definition.requiredApprovals ? { requiredApprovals: definition.requiredApprovals } : {}),
    readState: (context) => definition.readState(capabilityContext(context)),
    requestedValue: definition.requestedValue,
    apply: (context, value, options) => definition.apply(capabilityContext(context), value, options),
    ...(definition.normalizeParams ? { normalizeParams: definition.normalizeParams } : {}),
    ...(definition.validateState
      ? { validateState: (state, context) => definition.validateState!(state, capabilityContext(context)) }
      : {}),
    ...(definition.resultExtras ? { resultExtras: definition.resultExtras } : {}),
  };
  return registered;
}

export type ParsedOperationParams =
  | { success: true; params: Record<string, unknown> }
  | { success: false; message: string };

export function parseControlledOperationParams(
  definition: Pick<RegisteredOperation, "schema" | "normalizeParams">,
  input: unknown,
): ParsedOperationParams {
  const parsed = definition.schema.safeParse(input ?? {});
  if (!parsed.success) {
    return { success: false, message: parsed.error.issues[0]?.message ?? "Parámetros de operación no válidos" };
  }
  const params = parsed.data as Record<string, unknown>;
  return { success: true, params: definition.normalizeParams ? definition.normalizeParams(params) : params };
}
