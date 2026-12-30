import { createHash } from "node:crypto";
import { getOperationDefinition, operationCatalog, parseControlledOperationParams } from "./catalog.js";

export interface RunbookStep {
  operationId: string;
  params: Record<string, unknown>;
  note: string;
}

export interface RunbookTemplate {
  id: string;
  version: number;
  title: string;
  description: string;
  risk: "change_reversible" | "change_critical";
  approved: true;
  approvedByRole: string;
  approvedAt: string;
  warnings: string[];
  steps: RunbookStep[];
}

const templates: RunbookTemplate[] = [
  {
    id: "firewall-allow-https",
    version: 1,
    title: "Permitir HTTPS entrante en Windows Firewall",
    description: "Crea una regla estructurada de firewall para permitir TCP 443 entrante en todos los perfiles.",
    risk: "change_reversible",
    approved: true,
    approvedByRole: "root",
    approvedAt: "2026-12-27T00:00:00.000Z",
    warnings: ["Verifica que el puerto 443 no esté reservado por otro servicio."],
    steps: [{
      operationId: "windows.firewall.rule.create",
      params: { ruleName: "InfraOps HTTPS", direction: "inbound", action: "allow", protocol: "tcp", localPort: "443", profile: "any" },
      note: "Crear regla Allow TCP 443; si falla la verificación se elimina automáticamente.",
    }],
  },
  {
    id: "restart-spooler-service",
    version: 1,
    title: "Reiniciar servicio Print Spooler",
    description: "Reinicia el servicio Spooler con verificación de estado y rollback al estado anterior.",
    risk: "change_reversible",
    approved: true,
    approvedByRole: "root",
    approvedAt: "2026-12-27T00:00:00.000Z",
    warnings: ["Los trabajos de impresión en curso pueden perderse."],
    steps: [{
      operationId: "windows.service.control",
      params: { serviceName: "Spooler", action: "restart" },
      note: "Reiniciar Spooler (servicio no protegido).",
    }],
  },
  {
    id: "scheduled-maintenance-restart",
    version: 1,
    title: "Reinicio programado de mantenimiento",
    description: "Programa un reinicio controlado con 5 minutos de aviso mediante la tarea reservada de energía.",
    risk: "change_critical",
    approved: true,
    approvedByRole: "root",
    approvedAt: "2026-12-27T00:00:00.000Z",
    warnings: ["Requiere doble aprobación por ser operación crítica.", "Avisa a los usuarios antes de aprobar."],
    steps: [{
      operationId: "windows.power.control",
      params: { action: "restart", delaySeconds: 300 },
      note: "Cancelar la tarea programada si la verificación falla.",
    }],
  },
  {
    id: "disable-rdp-maintenance",
    version: 1,
    title: "Deshabilitar RDP temporalmente",
    description: "Deshabilita Escritorio remoto mediante la clave allowlist fDenyTSConnections.",
    risk: "change_critical",
    approved: true,
    approvedByRole: "root",
    approvedAt: "2026-12-27T00:00:00.000Z",
    warnings: ["Operación crítica: puede cortar el acceso remoto. Verifica acceso alternativo."],
    steps: [{
      operationId: "windows.rdp.set_enabled",
      params: { enabled: false },
      note: "Solo usar con acceso de consola/out-of-band disponible.",
    }],
  },
  {
    id: "linux-firewall-allow-https",
    version: 1,
    title: "Permitir HTTPS entrante en firewall Linux",
    description: "Agrega una regla permanente para permitir TCP 443 en ufw o firewalld.",
    risk: "change_reversible",
    approved: true,
    approvedByRole: "root",
    approvedAt: "2026-12-30T00:00:00.000Z",
    warnings: ["El firewall debe estar activo; revisa que el puerto 443 no sea usado por otro servicio."],
    steps: [{
      operationId: "linux.firewall.port.allow",
      params: { port: 443, protocol: "tcp" },
      note: "Agregar regla TCP 443; se revierte si la verificación falla.",
    }],
  },
  {
    id: "linux-reload-nginx",
    version: 1,
    title: "Validar y recargar nginx",
    description: "Valida la configuración de nginx y lo recarga mediante systemd.",
    risk: "change_reversible",
    approved: true,
    approvedByRole: "root",
    approvedAt: "2026-12-30T00:00:00.000Z",
    warnings: ["La recarga corta conexiones activas brevemente; se exige configuración válida."],
    steps: [{
      operationId: "linux.web.service.reload",
      params: { service: "nginx", action: "reload" },
      note: "Validar con nginx -t y recargar; si falla, reintentar con restart.",
    }],
  },
  {
    id: "linux-backup-configs",
    version: 1,
    title: "Crear backup local de configuraciones Linux",
    description: "Crea un backup tar.gz verificado de configuraciones del sistema en /var/backups/infraops.",
    risk: "change_reversible",
    approved: true,
    approvedByRole: "root",
    approvedAt: "2026-12-30T00:00:00.000Z",
    warnings: ["El backup es local; no sustituye una copia externa."],
    steps: [{
      operationId: "linux.backup.create",
      params: { name: "configs-before-change", profile: "configs" },
      note: "Verificar tamaño, SHA-256 e integridad del archivo generado.",
    }],
  },
  {
    id: "linux-journald-retention-200m",
    version: 1,
    title: "Limitar retención de journald a 200M",
    description: "Configura SystemMaxUse=200M en un drop-in administrado de journald.",
    risk: "change_reversible",
    approved: true,
    approvedByRole: "root",
    approvedAt: "2026-12-30T00:00:00.000Z",
    warnings: ["Reduce el espacio máximo de logs; verifica las necesidades de retención antes de aprobar."],
    steps: [{
      operationId: "linux.logs.journald.retention.set",
      params: { maxUse: "200M" },
      note: "Escribir drop-in, reiniciar journald y verificar el contenido.",
    }],
  },
  {
    id: "linux-scheduled-maintenance-restart",
    version: 1,
    title: "Reinicio programado de mantenimiento Linux",
    description: "Programa un reinicio controlado con 5 minutos de aviso mediante timer transitorio de systemd.",
    risk: "change_critical",
    approved: true,
    approvedByRole: "root",
    approvedAt: "2026-12-30T00:00:00.000Z",
    warnings: ["Requiere doble aprobación por ser operación crítica.", "Avisa a los usuarios y confirma con servers.reboot_verification."],
    steps: [{
      operationId: "linux.power.schedule",
      params: { action: "restart", delaySeconds: 300 },
      note: "Cancelar con linux.power.cancel si no se confirma la ventana.",
    }],
  },
];

function validateTemplates(): readonly RunbookTemplate[] {
  const seen = new Set<string>();
  for (const template of templates) {
    if (!/^[a-z0-9][a-z0-9-]{2,79}$/.test(template.id)) throw new Error(`Plantilla de runbook con id inválido: ${template.id}`);
    if (seen.has(template.id)) throw new Error(`Plantilla de runbook duplicada: ${template.id}`);
    seen.add(template.id);
    if (!Number.isInteger(template.version) || template.version < 1) throw new Error(`Versión inválida en runbook ${template.id}`);
    if (template.approved !== true || !template.approvedAt || !template.approvedByRole) throw new Error(`Runbook no aprobado: ${template.id}`);
    if (!template.steps.length) throw new Error(`Runbook sin pasos: ${template.id}`);
    for (const step of template.steps) {
      const definition = getOperationDefinition(step.operationId);
      if (!definition) throw new Error(`Runbook ${template.id} referencia operación inexistente: ${step.operationId}`);
      if (definition.secretParams?.length) throw new Error(`Runbook ${template.id} no puede incluir parámetros secretos (${step.operationId})`);
      const parsed = parseControlledOperationParams(definition, step.params);
      if (!parsed.success) throw new Error(`Runbook ${template.id} tiene parámetros inválidos para ${step.operationId}: ${parsed.message}`);
    }
  }
  return templates;
}

export const runbookCatalog: readonly RunbookTemplate[] = Object.freeze(validateTemplates());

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

export const runbookCatalogIntegrity = {
  algorithm: "sha256" as const,
  digest: createHash("sha256").update(JSON.stringify(canonicalize(runbookCatalog))).digest("hex"),
};

export function findRunbook(id: string, version?: number): RunbookTemplate | null {
  return runbookCatalog.find((template) => template.id === id && (version === undefined || template.version === version)) ?? null;
}

export function validateRunbookReferences(): number {
  return operationCatalog.length;
}
