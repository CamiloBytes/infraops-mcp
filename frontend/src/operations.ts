import type { OperationCatalogEntry, OperationParamsProperty, OperationRequest } from "@infraops/contracts";

const fieldLabels: Record<string, string> = {
  ruleName: "Nombre",
  enabled: "Estado",
  taskName: "Nombre de la tarea",
  taskPath: "Ruta de la tarea",
  serviceName: "Nombre del servicio",
  action: "Acción",
  startupType: "Tipo de inicio",
  direction: "Dirección",
  protocol: "Protocolo",
  localPort: "Puerto local (opcional)",
  profile: "Perfil",
  group: "Grupo local",
  member: "Usuario local",
  userName: "Usuario local",
  password: "Contraseña",
  description: "Descripción",
  key: "Parámetro",
  value: "Valor",
  unitName: "Unidad systemd",
  kbArticleIds: "Actualizaciones KB",
  delaySeconds: "Aviso (segundos)",
  setting: "Configuración",
};

const optionLabels: Record<string, string> = {
  start: "Iniciar",
  stop: "Detener",
  restart: "Reiniciar",
  reload: "Recargar",
  automatic: "Automática",
  manual: "Manual",
  disabled: "Deshabilitada",
  inbound: "Entrante",
  outbound: "Saliente",
  allow: "Permitir",
  block: "Bloquear",
  tcp: "TCP",
  udp: "UDP",
  icmpv4: "ICMPv4",
  any: "Todos",
  domain: "Dominio",
  private: "Privada",
  public: "Pública",
  remote_desktop_users: "Usuarios de escritorio remoto",
  remote_management_users: "Usuarios de administración remota",
  clear_pagefile_at_shutdown: "Limpiar archivo de paginación al apagar",
  limit_blank_password_use: "Limitar uso de contraseñas en blanco",
  restrict_null_session_access: "Restringir acceso de sesiones nulas",
};

export const operationRiskLabels: Record<OperationCatalogEntry["risk"], string> = {
  read: "Lectura",
  change_reversible: "Cambio reversible",
  change_critical: "Cambio crítico",
};

export function operationFieldLabel(name: string): string {
  return fieldLabels[name] ?? name.replace(/([a-z])([A-Z])/g, "$1 $2");
}

export function operationOptionLabel(option: string): string {
  return optionLabels[option] ?? option;
}

export interface OperationPlan {
  summary?: string;
  target?: string;
  before?: unknown;
  requested?: unknown;
  warnings?: string[];
  requiredApprovals?: number;
  impact?: { before?: unknown; requested?: unknown };
}

function planWarnings(plan: OperationPlan): string[] {
  return Array.isArray(plan.warnings) ? plan.warnings.filter((warning): warning is string => typeof warning === "string") : [];
}

export function parseOperationPlan(item: OperationRequest): OperationPlan {
  try {
    return JSON.parse(item.planJson) as OperationPlan;
  } catch {
    return {};
  }
}

export interface OperationInterpretation {
  plan: OperationPlan;
  summary: string;
  warnings: string[];
  resultText: string;
  resultKind: "none" | "verified" | "failed" | "raw";
  rollback: string | null;
}

export function interpretOperation(item: OperationRequest): OperationInterpretation {
  const plan = parseOperationPlan(item);
  const summary = plan.summary ?? item.operationId;
  const warnings = planWarnings(plan);
  if (!item.result) {
    return { plan, summary, warnings, resultText: "", resultKind: "none", rollback: null };
  }
  try {
    const result = JSON.parse(item.result) as { error?: string; errorDetail?: string; rollback?: string; verified?: boolean; truncated?: boolean };
    if (result.error) {
      const rollback = result.rollback && result.rollback !== "not_needed" ? result.rollback : null;
      const detail = typeof result.errorDetail === "string" && result.errorDetail.trim() ? ` (${result.errorDetail.trim()})` : "";
      const truncated = result.truncated === true ? " · resultado truncado" : "";
      return {
        plan,
        summary,
        warnings,
        resultText: `${result.error}${detail}${truncated}${rollback ? ` · rollback: ${rollback}` : ""}`,
        resultKind: "failed",
        rollback,
      };
    }
    if (result.verified) {
      return { plan, summary, warnings, resultText: result.truncated === true ? "Verificado · resultado truncado" : "Verificado", resultKind: "verified", rollback: null };
    }
  } catch {
    // Resultado no JSON: se muestra el texto original.
  }
  return { plan, summary, warnings, resultText: item.result, resultKind: "raw", rollback: null };
}

export function operationResultLabel(item: OperationRequest): string {
  return interpretOperation(item).resultText;
}

export function parseOperationParams(item: Pick<OperationRequest, "paramsJson">): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(item.paramsJson) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function operationAuditRef(item: Pick<OperationRequest, "id" | "result">): string {
  if (item.result) {
    try {
      const result = JSON.parse(item.result) as { auditRef?: unknown };
      if (typeof result.auditRef === "string" && result.auditRef.trim()) return result.auditRef;
    } catch {
      // Resultado no JSON: se usa la referencia canónica del trabajo.
    }
  }
  return `operation:${item.id}`;
}

export function formatOperationValue(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "boolean") return value ? "sí" : "no";
  return String(value);
}

export interface OperationPermissionSnapshot {
  canApprove: boolean;
  canRequest: boolean;
}

export interface OperationAllowedActions {
  approve: boolean;
  reject: boolean;
  cancel: boolean;
  cancelLabel: string;
  retry: boolean;
}

export function operationActions(
  item: OperationRequest,
  viewerId: string,
  permissions: OperationPermissionSnapshot,
): OperationAllowedActions {
  const own = item.requestedBy === viewerId;
  const pending = item.status === "pending";
  const queued = item.status === "queued";
  const alreadyApproved = item.approverIds?.includes(viewerId) === true;
  const canReview = pending && permissions.canApprove && !own && !alreadyApproved;
  return {
    approve: canReview,
    reject: canReview,
    cancel: own && (pending || queued),
    cancelLabel: queued ? "Cancelar en cola" : "Cancelar",
    retry: item.status === "failed" && own && permissions.canRequest,
  };
}

export interface OperationApprovalProgress {
  partial: boolean;
  approvalCount: number;
  requiredApprovals: number;
  remaining: number;
  label: string;
}

export function operationApprovalProgress(
  item: Pick<OperationRequest, "status" | "approvalCount" | "requiredApprovals">,
): OperationApprovalProgress {
  const approvalCount = Number.isFinite(item.approvalCount) ? Math.max(0, item.approvalCount) : 0;
  const requiredApprovals = Number.isFinite(item.requiredApprovals) ? Math.max(1, item.requiredApprovals) : 1;
  const remaining = Math.max(0, requiredApprovals - approvalCount);
  const partial = item.status === "pending" && approvalCount > 0 && remaining > 0;
  const label = partial
    ? `Aprobación parcial ${approvalCount}/${requiredApprovals} · ${remaining === 1 ? "falta 1 aprobación" : `faltan ${remaining} aprobaciones`}`
    : `${approvalCount}/${requiredApprovals}`;
  return { partial, approvalCount, requiredApprovals, remaining, label };
}

export type OperationFormFieldKind = "select" | "boolean" | "list" | "number" | "text" | "password";

export interface OperationFormField {
  name: string;
  label: string;
  required: boolean;
  kind: OperationFormFieldKind;
  property: OperationParamsProperty;
  placeholder?: string;
  hint?: string;
}

function fieldKind(property: OperationParamsProperty): OperationFormFieldKind {
  if (property.writeOnly === true || property.format === "password") return "password";
  if (property.enum?.length) return "select";
  if (property.type === "boolean") return "boolean";
  if (property.type === "array") return "list";
  if (property.type === "number" || property.type === "integer") return "number";
  return "text";
}

export function operationFormFields(operation: OperationCatalogEntry): OperationFormField[] {
  const requiredFields = new Set(operation.paramsSchema.required ?? []);
  return Object.entries(operation.paramsSchema.properties).map(([name, property]) => {
    const kind = fieldKind(property);
    const isKbList = kind === "list" && (name.toLowerCase().includes("kb") || Boolean(property.items?.pattern?.includes("KB")));
    return {
      name,
      label: operationFieldLabel(name),
      required: requiredFields.has(name),
      kind,
      property,
      ...(kind === "list"
        ? {
          placeholder: isKbList ? "KB5031234, KB5035678" : "Valores separados por coma o salto de línea",
          hint: isKbList ? "Escribe uno o varios KB separados por coma o salto de línea." : "Separa los valores con coma o salto de línea.",
        }
        : kind === "number"
          ? {
            placeholder: property.default !== undefined ? String(property.default) : undefined,
            ...(property.minimum !== undefined || property.maximum !== undefined
              ? { hint: `Valor entero entre ${property.minimum ?? "…"} y ${property.maximum ?? "…"}.` }
              : {}),
          }
          : kind === "password"
            ? { hint: "Se cifra en reposo y no se muestra en el historial." }
            : kind === "text" && property.pattern
              ? { placeholder: "Valor validado" }
              : {}),
    };
  });
}

export function initialOperationValues(operation: OperationCatalogEntry | undefined): Record<string, string> {
  if (!operation) return {};
  const values: Record<string, string> = {};
  for (const field of operationFormFields(operation)) {
    if (field.kind === "select") values[field.name] = field.property.enum?.[0] ?? "";
    else if (field.kind === "boolean") values[field.name] = "true";
    else if (field.kind === "number" && field.property.default !== undefined) values[field.name] = String(field.property.default);
    else values[field.name] = "";
  }
  return values;
}

export function parseOperationListValue(raw: string): string[] {
  return raw.split(/[\s,;]+/).map((value) => value.trim()).filter(Boolean);
}

export type OperationParamsBuildResult =
  | { ok: true; params: Record<string, unknown> }
  | { ok: false; message: string };

export function buildOperationParams(
  operation: OperationCatalogEntry,
  values: Record<string, string>,
): OperationParamsBuildResult {
  const params: Record<string, unknown> = {};
  for (const field of operationFormFields(operation)) {
    const raw = values[field.name] ?? "";
    if (field.kind === "boolean") {
      params[field.name] = raw === "true";
      continue;
    }
    if (field.kind === "select") {
      if (raw !== "" || field.required) params[field.name] = raw;
      continue;
    }
    if (field.kind === "list") {
      const items = parseOperationListValue(raw);
      if (items.length === 0) {
        if (field.required) return { ok: false, message: `Indica al menos un valor para ${field.label}.` };
        continue;
      }
      const minItems = field.property.minItems;
      const maxItems = field.property.maxItems;
      if (minItems !== undefined && items.length < minItems) {
        return { ok: false, message: `Indica al menos ${minItems} valores para ${field.label}.` };
      }
      if (maxItems !== undefined && items.length > maxItems) {
        return { ok: false, message: `No puedes indicar más de ${maxItems} valores para ${field.label}.` };
      }
      params[field.name] = items;
      continue;
    }
    if (field.kind === "number") {
      const text = raw.trim();
      if (text === "") {
        if (field.required) return { ok: false, message: `Indica un valor numérico para ${field.label}.` };
        continue;
      }
      const numeric = Number(text);
      if (!Number.isFinite(numeric) || !Number.isInteger(numeric)) {
        return { ok: false, message: `Indica un número entero para ${field.label}.` };
      }
      if (field.property.minimum !== undefined && numeric < field.property.minimum) {
        return { ok: false, message: `${field.label} debe ser al menos ${field.property.minimum}.` };
      }
      if (field.property.maximum !== undefined && numeric > field.property.maximum) {
        return { ok: false, message: `${field.label} no puede superar ${field.property.maximum}.` };
      }
      params[field.name] = numeric;
      continue;
    }
    if (field.kind === "password") {
      if (raw !== "" || field.required) params[field.name] = raw;
      continue;
    }
    const value = raw.trim();
    if (value !== "" || field.required) params[field.name] = value;
  }
  return { ok: true, params };
}

export interface ConfirmOptions {
  title: string;
  description?: string;
  confirmLabel?: string;
  cancelLabel?: string;
  tone?: "default" | "danger";
}

export interface ConfirmedMutationOptions<Result> {
  confirm: (options: ConfirmOptions) => Promise<boolean>;
  confirmation: ConfirmOptions;
  mutate: () => Promise<Result>;
  toast: (message: string, error?: boolean) => void;
  message: (result: Result) => { text: string; error?: boolean };
  refresh: () => void;
  handleError: (error: unknown) => void;
}

export async function runConfirmedMutation<Result>(options: ConfirmedMutationOptions<Result>): Promise<void> {
  const confirmed = await options.confirm(options.confirmation);
  if (!confirmed) return;
  try {
    const result = await options.mutate();
    const feedback = options.message(result);
    options.toast(feedback.text, feedback.error === true);
    options.refresh();
  } catch (error) {
    options.handleError(error);
  }
}
