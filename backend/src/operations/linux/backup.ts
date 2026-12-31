import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const backupNameSchema = z.string().trim().regex(/^[a-z0-9][a-z0-9_-]{0,47}$/, "El nombre de backup debe usar minúsculas, números, guion o guion bajo (máx. 48).");
const backupCreateSchema = z.object({
  name: backupNameSchema,
  profile: z.enum(["configs", "web"], { message: "El perfil debe ser configs o web." }),
}).strict();
const backupRemoveSchema = z.object({ name: backupNameSchema }).strict();

type BackupCreateParams = { name: string; profile: "configs" | "web" };
type BackupRemoveParams = { name: string };

export const linuxBackupOperations = [
  defineOperation({
    id: "linux.backup.create",
    version: 1,
    title: "Crear backup local Linux",
    description: "Crea un archivo /var/backups/infraops/<nombre>.tar.gz con un perfil fijo de rutas (configs: nginx/ssh/systemd/rsyslog; web: /var/www), permisos root 0600, verificación tar y SHA-256; elimina el archivo si falla. Requiere aprobación de otra persona.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_reversible", requiresApproval: true, supportsDryRun: true, timeoutMs: 180_000, maxAttempts: 1, supportsRollback: true,
    schema: backupCreateSchema,
    summarize: (params: BackupCreateParams) => `Crear backup ${params.name} del perfil ${params.profile}`,
    connectorCapability: "linux.backup",
    examples: [{ name: "configs_20261230", profile: "configs" }],
    warnings: ["El backup se guarda localmente en /var/backups/infraops; no sustituye una copia externa.", "Solo se permiten los perfiles fijos configs y web; el archivo se crea con permisos 0600."],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxBackupState(server, credentials, String(params.name));
      return { value: state.present ? "present" : "absent", target: `backup:${state.name}`, snapshot: { available: state.available, present: state.present, profile: params.profile } };
    },
    requestedValue: () => "present",
    validateState(state) {
      const s = state.snapshot as { available?: boolean } | undefined;
      if (s?.available !== true) failPrecondition("tar/sha256sum no están disponibles en el servidor");
      if (state.value === "present") failPrecondition("Ya existe un backup con ese nombre");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) { await connector.removeLinuxBackup(server, credentials, String(params.name)); return; }
      await connector.createLinuxBackup(server, credentials, String(params.name), params.profile as "configs" | "web");
    },
    resultExtras(state) {
      const s = state.snapshot as { profile?: string } | undefined;
      return { backupState: state.value, ...(s?.profile ? { backupProfile: s.profile } : {}) };
    },
  }),
  defineOperation({
    id: "linux.backup.remove",
    version: 1,
    title: "Eliminar backup local Linux",
    description: "Elimina un backup existente de /var/backups/infraops y verifica su ausencia. Operación reversible? No tiene rollback automático. Requiere aprobación de otra persona.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_reversible", requiresApproval: true, supportsDryRun: true, timeoutMs: 30_000, maxAttempts: 1, supportsRollback: false,
    schema: backupRemoveSchema,
    summarize: (params: BackupRemoveParams) => `Eliminar backup local ${params.name}`,
    connectorCapability: "linux.backup",
    examples: [{ name: "configs_20261230" }],
    warnings: ["Eliminar un backup local es irreversible; verifica que exista una copia externa antes de aprobar."],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxBackupState(server, credentials, String(params.name));
      return { value: state.present ? "present" : "absent", target: `backup:${state.name}`, snapshot: { available: state.available, present: state.present } };
    },
    requestedValue: () => "absent",
    validateState(state) {
      const s = state.snapshot as { available?: boolean } | undefined;
      if (s?.available !== true) failPrecondition("El helper de backups no está disponible en el servidor");
      if (state.value !== "present") failPrecondition("El backup no existe");
    },
    async apply({ connector, server, credentials, params }) {
      await connector.removeLinuxBackup(server, credentials, String(params.name));
    },
    resultExtras: (state) => ({ backupState: state.value }),
  }),
  defineOperation({
    id: "linux.backup.verify",
    version: 1,
    title: "Verificar restauración de backup local Linux",
    description: "Comprueba que un backup de /var/backups/infraops se puede listar y extraer en un directorio temporal aislado; rechaza rutas absolutas o con .. y no sobrescribe archivos del sistema. Requiere aprobación de otra persona.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_reversible", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: false,
    schema: backupRemoveSchema,
    summarize: (params: BackupRemoveParams) => `Verificar restauración del backup local ${params.name}`,
    connectorCapability: "linux.backup",
    examples: [{ name: "configs_20261230" }],
    warnings: [
      "La verificación extrae el contenido en un directorio temporal y lo elimina; no restaura sobre las rutas originales.",
      "Revisa manualmente el contenido antes de ejecutar una restauración real en producción.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxBackupState(server, credentials, String(params.name));
      return { value: state.present ? "present" : "absent", target: `backup:${state.name}`, snapshot: { available: state.available, present: state.present, sizeBytes: state.sizeBytes, sha256: state.sha256 } };
    },
    requestedValue: () => "present",
    validateState(state) {
      const s = state.snapshot as { available?: boolean } | undefined;
      if (s?.available !== true) failPrecondition("El helper de backups no está disponible en el servidor");
      if (state.value !== "present") failPrecondition("El backup no existe");
    },
    async apply({ connector, server, credentials, params }) {
      await connector.verifyLinuxBackup(server, credentials, String(params.name));
    },
    resultExtras: (state) => ({ backupState: state.value, restoreVerified: true }),
  }),
  defineOperation({
    id: "linux.backup.restore",
    version: 1,
    title: "Restaurar backup local Linux en rutas originales",
    description: "Valida que el backup no contenga rutas absolutas ni .., comprueba extracción en un directorio temporal y luego lo extrae con permisos sobre las rutas originales del perfil (configs: nginx/ssh/systemd/rsyslog; web: /var/www). Operación crítica sin rollback automático; revisa el contenido antes de aprobar. Requiere 2 aprobaciones.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 180_000, maxAttempts: 1, supportsRollback: false,
    schema: backupRemoveSchema,
    summarize: (params: BackupRemoveParams) => `Restaurar backup local ${params.name} en rutas originales`,
    connectorCapability: "linux.backup",
    examples: [{ name: "configs_20261230" }],
    warnings: [
      "La restauración sobrescribe archivos originales del perfil y no tiene rollback automático; revisa el contenido antes de aprobar.",
      "Solo se permiten backups locales creados por InfraOps con rutas relativas seguras; se rechazan rutas absolutas y segmentos ..",
      "Operación crítica: requiere dos aprobaciones distintas.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxBackupState(server, credentials, String(params.name));
      return { value: state.present ? "present" : "absent", target: `backup:${state.name}`, snapshot: { available: state.available, present: state.present, sizeBytes: state.sizeBytes, sha256: state.sha256 } };
    },
    requestedValue: () => "present",
    validateState(state) {
      const s = state.snapshot as { available?: boolean } | undefined;
      if (s?.available !== true) failPrecondition("El helper de backups no está disponible en el servidor");
      if (state.value !== "present") failPrecondition("El backup no existe");
    },
    async apply({ connector, server, credentials, params }) {
      await connector.restoreLinuxBackup(server, credentials, String(params.name));
    },
    resultExtras: (state) => ({ backupState: state.value, restored: true }),
  }),
];
