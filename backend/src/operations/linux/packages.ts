import { z } from "zod";
import { config } from "../../config.js";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const DEFAULT_PACKAGE_ALLOWLIST = ["acl", "apache2", "apparmor-utils", "caddy", "curl", "git", "haproxy", "htop", "httpd", "jq", "nginx", "tmux", "tree", "unzip", "vim", "wget", "zip"] as const;

const packageNameSchema = z.string()
  .trim()
  .min(1, "Indica el nombre del paquete.")
  .max(81, "El nombre del paquete es demasiado largo.")
  .regex(/^[a-z0-9][a-z0-9+._-]{0,80}$/, "Usa un nombre de paquete válido en minúsculas, sin rutas ni comodines.");
const packageSchema = z.object({ packageName: packageNameSchema }).strict();
const emptySchema = z.object({}).strict();

type PackageParams = { packageName: string };

const repositorySetSchema = z.object({
  repositoryId: z.string().trim().regex(/^[A-Za-z0-9._-]{1,80}:[A-Za-z0-9._-]{1,80}$/, "Usa un identificador de repositorio válido (archivo:sección o archivo:línea)."),
  enabled: z.boolean(),
}).strict();
type RepositorySetParams = { repositoryId: string; enabled: boolean };

export function linuxPackageAllowlist(): Set<string> {
  return new Set([...DEFAULT_PACKAGE_ALLOWLIST, ...config.linuxPackageAllowlist]);
}

export function isAllowedLinuxPackage(name: string): boolean {
  return linuxPackageAllowlist().has(name.trim().toLowerCase());
}

function assertAllowedPackage(name: string): void {
  if (!isAllowedLinuxPackage(name)) {
    failPrecondition(`El paquete "${name}" no está en la allowlist; usa un paquete permitido o agrégalo en LINUX_PACKAGE_ALLOWLIST`);
  }
}

function packageSnapshot(snapshot: unknown): { manager?: string; version?: string | null } {
  if (!snapshot || typeof snapshot !== "object") return {};
  const value = snapshot as { manager?: unknown; version?: unknown };
  return {
    ...(typeof value.manager === "string" ? { manager: value.manager } : {}),
    ...(typeof value.version === "string" || value.version === null ? { version: value.version as string | null } : {}),
  };
}

export const linuxPackageOperations = [
  defineOperation({
    id: "linux.package.install",
    version: 1,
    title: "Instalar paquete Linux de allowlist",
    description: "Instala un paquete permitido en la allowlist mediante apt, dnf, yum o zypper según la distribución, verifica su instalación y lo desinstala en rollback si falla. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 300_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: packageSchema,
    summarize: (params: PackageParams) => `Instalar paquete ${params.packageName}`,
    connectorCapability: "linux.package",
    examples: [{ packageName: "tree" }],
    warnings: [
      "Instala el paquete y sus dependencias desde los repositorios configurados en el servidor.",
      "Si la verificación falla, el rollback intenta desinstalar el paquete instalado.",
    ],
    async readState({ connector, server, credentials, params }) {
      const packageName = String(params.packageName);
      const state = await connector.getLinuxPackageState(server, credentials, packageName);
      return {
        value: state.installed ? "installed" : "absent",
        target: `package:${packageName}`,
        snapshot: { manager: state.manager, version: state.version },
      };
    },
    requestedValue: () => "installed",
    validateState(state, { params }) {
      const packageName = String(params.packageName);
      assertAllowedPackage(packageName);
      if (state.value !== "absent") failPrecondition("El paquete ya está instalado");
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxPackageState(server, credentials, String(params.packageName), value === "installed");
    },
    resultExtras(state) {
      const snapshot = packageSnapshot(state.snapshot);
      return {
        ...(snapshot.manager ? { packageManager: snapshot.manager } : {}),
        ...(snapshot.version !== undefined ? { packageVersion: snapshot.version } : {}),
      };
    },
  }),
  defineOperation({
    id: "linux.package.remove",
    version: 1,
    title: "Desinstalar paquete Linux de allowlist",
    description: "Desinstala un paquete permitido en la allowlist mediante apt, dnf, yum o zypper según la distribución. La desinstalación no tiene rollback automático. Requiere aprobación crítica.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 300_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: packageSchema,
    summarize: (params: PackageParams) => `Desinstalar paquete ${params.packageName}`,
    connectorCapability: "linux.package",
    examples: [{ packageName: "tree" }],
    warnings: [
      "La desinstalación de paquetes no tiene rollback automático; verifica dependencias y servicios antes de aprobar.",
      "Solo permite paquetes de la allowlist configurada (LINUX_PACKAGE_ALLOWLIST y lista integrada).",
    ],
    async readState({ connector, server, credentials, params }) {
      const packageName = String(params.packageName);
      const state = await connector.getLinuxPackageState(server, credentials, packageName);
      return {
        value: state.installed ? "installed" : "absent",
        target: `package:${packageName}`,
        snapshot: { manager: state.manager, version: state.version },
      };
    },
    requestedValue: () => "absent",
    validateState(state, { params }) {
      const packageName = String(params.packageName);
      assertAllowedPackage(packageName);
      if (state.value !== "installed") failPrecondition("El paquete no está instalado");
    },
    async apply({ connector, server, credentials, params }, value, options) {
      if (options.revert) return;
      await connector.setLinuxPackageState(server, credentials, String(params.packageName), value === "installed");
    },
    resultExtras(state) {
      const snapshot = packageSnapshot(state.snapshot);
      return {
        ...(snapshot.manager ? { packageManager: snapshot.manager } : {}),
      };
    },
  }),
  defineOperation({
    id: "linux.package.update_security",
    version: 1,
    title: "Instalar actualizaciones de seguridad Linux",
    description: "Aplica las actualizaciones de seguridad pendientes con apt, dnf, yum o zypper y verifica que no queden pendientes. Puede requerir reinicio y no tiene rollback automático. Requiere aprobación crítica.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 900_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: emptySchema,
    summarize: () => "Instalar actualizaciones de seguridad pendientes en el servidor Linux",
    connectorCapability: "linux.package",
    examples: [{}],
    warnings: [
      "Puede actualizar muchos paquetes y requerir reinicio del servidor; verifica el estado con servers.reboot_required.",
      "No tiene rollback automático; revisa la vista previa antes de aprobar.",
    ],
    async readState({ connector, server, credentials }) {
      const state = await connector.getLinuxSecurityUpdates(server, credentials);
      return {
        value: state.updates.length > 0 ? "pending" : "up_to_date",
        target: "packages:security",
        snapshot: { manager: state.manager, updates: state.updates },
      };
    },
    requestedValue: () => "up_to_date",
    validateState(state) {
      if (state.value !== "pending") failPrecondition("No hay actualizaciones de seguridad pendientes");
    },
    async apply({ connector, server, credentials }, _value, options) {
      if (options.revert) return;
      await connector.applyLinuxSecurityUpdates(server, credentials);
    },
    resultExtras(state) {
      const snapshot = packageSnapshot(state.snapshot);
      const count = state.snapshot && typeof state.snapshot === "object" && Array.isArray((state.snapshot as { updates?: unknown }).updates)
        ? (state.snapshot as { updates: unknown[] }).updates.length
        : 0;
      return {
        ...(snapshot.manager ? { packageManager: snapshot.manager } : {}),
        remainingSecurityUpdates: count,
      };
    },
  }),
  defineOperation({
    id: "linux.package.clean_cache",
    version: 1,
    title: "Limpiar caché de paquetes Linux",
    description: "Limpia la caché local del gestor de paquetes (apt, dnf, yum o zypper) después de verificar que contiene archivos. No tiene rollback automático. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 120_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: emptySchema,
    summarize: () => "Limpiar la caché local de paquetes",
    connectorCapability: "linux.package",
    examples: [{}],
    warnings: [
      "La limpieza de caché no se puede revertir; los paquetes se volverán a descargar si se necesitan.",
    ],
    async readState({ connector, server, credentials }) {
      const state = await connector.getLinuxPackageCacheState(server, credentials);
      return {
        value: state.populated ? "populated" : "empty",
        target: `package_cache:${state.manager}`,
        snapshot: { manager: state.manager },
      };
    },
    requestedValue: () => "empty",
    validateState(state) {
      if (state.value !== "populated") failPrecondition("La caché de paquetes ya está vacía");
    },
    async apply({ connector, server, credentials }, _value, options) {
      if (options.revert) return;
      await connector.cleanLinuxPackageCache(server, credentials);
    },
    resultExtras(state) {
      const snapshot = packageSnapshot(state.snapshot);
      return {
        ...(snapshot.manager ? { packageManager: snapshot.manager } : {}),
      };
    },
  }),
  defineOperation({
    id: "linux.package.repository.set",
    version: 1,
    title: "Habilitar o deshabilitar repositorio Linux aprobado",
    description: "Habilita o deshabilita un repositorio ya configurado en el servidor (sección de /etc/yum.repos.d o /etc/zypp/repos.d, línea de sources.list/.list o bloque .sources) mediante el helper root, verifica el estado posterior y restaura el estado previo en rollback. No permite agregar URLs ni claves arbitrarias. Requiere aprobación crítica (2 aprobaciones).",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 30_000, maxAttempts: 1, supportsRollback: true,
    schema: repositorySetSchema,
    summarize: (params: RepositorySetParams) => `${params.enabled ? "Habilitar" : "Deshabilitar"} repositorio ${params.repositoryId}`,
    connectorCapability: "linux.package",
    examples: [{ repositoryId: "rocky.repo:extras", enabled: false }],
    warnings: [
      "Cambiar el estado de un repositorio afecta la disponibilidad de paquetes y actualizaciones de seguridad.",
      "Solo se permite alternar repositorios ya configurados; su definición y claves de firma no se modifican.",
      "Operación crítica: requiere dos aprobaciones distintas.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxRepositoryState(server, credentials, String(params.repositoryId));
      return {
        value: state.available && state.exists ? (state.enabled ? "enabled" : "disabled") : "unavailable",
        target: `repository:${state.id}`,
        snapshot: { available: state.available, exists: state.exists, enabled: state.enabled, file: state.file },
      };
    },
    requestedValue: (params) => params.enabled === true ? "enabled" : "disabled",
    validateState(state, { params }) {
      const snapshot = state.snapshot as { available?: boolean; exists?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("El helper de repositorios no está disponible en el servidor");
      if (snapshot?.exists !== true) failPrecondition("El repositorio no existe en la configuración del servidor");
      if (state.value === (params.enabled === true ? "enabled" : "disabled")) {
        failPrecondition(params.enabled === true ? "El repositorio ya está habilitado" : "El repositorio ya está deshabilitado");
      }
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const snapshot = options.snapshot as { enabled?: boolean } | undefined;
      if (options.revert) {
        await connector.setLinuxRepositoryState(server, credentials, String(params.repositoryId), snapshot?.enabled === true);
        return;
      }
      await connector.setLinuxRepositoryState(server, credentials, String(params.repositoryId), params.enabled === true);
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { file?: string | null } | undefined;
      return {
        repositoryId: state.target.replace(/^repository:/, ""),
        repositoryEnabled: state.value === "enabled",
        ...(snapshot?.file ? { repositoryFile: snapshot.file } : {}),
      };
    },
  }),
];
