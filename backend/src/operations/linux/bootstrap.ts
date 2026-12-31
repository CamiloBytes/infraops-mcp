import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const bootstrapProfileSchema = z.object({
  profile: z.enum(["helpers", "base"], { message: "El perfil debe ser helpers o base." }),
}).strict();

type BootstrapParams = { profile: "helpers" | "base" };

interface BootstrapSnapshot {
  available?: boolean;
  applied?: boolean;
  drift?: string;
  bundleHash?: string | null;
  appliedHash?: string | null;
  sudoersFile?: string | null;
  sudoersHash?: string | null;
  backupId?: string | null;
  conflicts?: string[];
  user?: string;
}

export const linuxBootstrapOperations = [
  defineOperation({
    id: "linux.bootstrap.profile.apply",
    version: 1,
    title: "Aplicar perfil de configuración base a servidor Linux",
    description: "Aplica un perfil de configuración versionado desde el helper root /usr/local/sbin/infraops-bootstrap-helper: helpers instala/actualiza todos los helpers root versionados y genera sudoers acotado solo para helpers; base instala además los paquetes base con el gestor de la distro. Verifica conflictos con archivos ajenos, publica helpers versionados por hash con symlinks atómicos, valida sudoers completo con visudo -c y sudo -l, usa backup, bloqueo y rollback automático, y verifica hashes/deriva; operación crítica con dos aprobaciones.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 600_000, maxAttempts: 1, supportsRollback: true,
    schema: bootstrapProfileSchema,
    summarize: (params: BootstrapParams) => `Aplicar perfil bootstrap ${params.profile} en el servidor`,
    connectorCapability: "linux.package",
    examples: [{ profile: "helpers" }, { profile: "base" }],
    warnings: [
      "Instala o actualiza helpers root versionados en /usr/local/lib/infraops y symlinks en /usr/local/sbin; escribe sudoers acotado para el usuario del conector.",
      "No sobrescribe helpers ni sudoers ajenos: si detecta archivos no gestionados por InfraOps, rechaza la operación antes de aprobar.",
      "El perfil base instala paquetes del sistema usando los repositorios configurados; puede tardar varios minutos y el rollback no revierte paquetes instalados.",
      "El rollback automático restaura helpers, sudoers y estado previos desde un backup atómico; requiere dos aprobaciones distintas.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxBootstrapState(server, credentials, params.profile as BootstrapParams["profile"], credentials.username);
      return {
        value: state.applied ? "applied" : "pending",
        target: `bootstrap:${params.profile}`,
        snapshot: {
          available: state.available,
          applied: state.applied,
          drift: state.drift,
          bundleHash: state.bundleHash,
          appliedHash: state.appliedHash,
          sudoersFile: state.sudoersFile,
          sudoersHash: state.sudoersHash,
          backupId: state.backupId,
          conflicts: state.conflicts,
          user: credentials.username,
        } satisfies BootstrapSnapshot,
      };
    },
    requestedValue: () => "applied",
    validateState(state) {
      const snapshot = state.snapshot as BootstrapSnapshot | undefined;
      if (snapshot?.available !== true) failPrecondition("El helper infraops-bootstrap-helper no está instalado en el servidor");
      const conflicts = snapshot.conflicts ?? [];
      if (conflicts.length > 0) {
        const detail = conflicts.slice(0, 10).join(", ");
        failPrecondition(`Conflictos con archivos no gestionados por InfraOps: ${detail}${conflicts.length > 10 ? "…" : ""}`);
      }
      if (state.value === "applied") failPrecondition("El perfil de bootstrap ya está aplicado con la versión actual del bundle");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const profile = params.profile as BootstrapParams["profile"];
      if (options.revert) {
        const snapshot = options.snapshot as BootstrapSnapshot | undefined;
        await connector.rollbackLinuxBootstrapProfile(server, credentials, profile, credentials.username, snapshot?.backupId ?? null);
        return;
      }
      await connector.applyLinuxBootstrapProfile(server, credentials, profile, credentials.username);
    },
    resultExtras(state) {
      const snapshot = state.snapshot as BootstrapSnapshot | undefined;
      return {
        bootstrapProfile: state.target.replace(/^bootstrap:/, ""),
        bootstrapApplied: state.value === "applied",
        ...(snapshot?.bundleHash ? { bootstrapBundleHash: snapshot.bundleHash } : {}),
        ...(snapshot?.appliedHash ? { bootstrapAppliedHash: snapshot.appliedHash } : {}),
        ...(snapshot?.drift ? { bootstrapDrift: snapshot.drift } : {}),
        ...(snapshot?.sudoersFile ? { bootstrapSudoersFile: snapshot.sudoersFile } : {}),
        ...(snapshot?.backupId ? { bootstrapBackupId: snapshot.backupId } : {}),
        ...(snapshot?.user ? { bootstrapUser: snapshot.user } : {}),
      };
    },
  }),
];
