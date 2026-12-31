import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const bootstrapProfileSchema = z.object({
  profile: z.enum(["helpers", "base"], { message: "El perfil debe ser helpers o base." }),
}).strict();

type BootstrapParams = { profile: "helpers" | "base" };

export const linuxBootstrapOperations = [
  defineOperation({
    id: "linux.bootstrap.profile.apply",
    version: 1,
    title: "Aplicar perfil de configuración base a servidor Linux",
    description: "Aplica un perfil de configuración versionado desde el helper root /usr/local/sbin/infraops-bootstrap-helper: helpers instala/actualiza todos los helpers root versionados y genera sudoers acotado para el usuario del conector; base instala además los paquetes base con el gestor de la distro. Verifica hash del bundle aplicado; operación crítica sin rollback.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 600_000, maxAttempts: 1, supportsRollback: false,
    schema: bootstrapProfileSchema,
    summarize: (params: BootstrapParams) => `Aplicar perfil bootstrap ${params.profile} en el servidor`,
    connectorCapability: "linux.package",
    examples: [{ profile: "helpers" }, { profile: "base" }],
    warnings: [
      "Instala o actualiza archivos root en /usr/local/sbin y escribe sudoers acotado para el usuario del conector.",
      "El perfil base instala paquetes del sistema usando los repositorios configurados; puede tardar varios minutos.",
      "No tiene rollback automático; requiere dos aprobaciones distintas.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxBootstrapState(server, credentials, params.profile as BootstrapParams["profile"], credentials.username);
      return {
        value: state.applied ? "applied" : "pending",
        target: `bootstrap:${params.profile}`,
        snapshot: { available: state.available, applied: state.applied, bundleHash: state.bundleHash, user: credentials.username },
      };
    },
    requestedValue: () => "applied",
    validateState(state) {
      const snapshot = state.snapshot as { available?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("El helper infraops-bootstrap-helper no está instalado en el servidor");
      if (state.value === "applied") failPrecondition("El perfil de bootstrap ya está aplicado con la versión actual del bundle");
    },
    async apply({ connector, server, credentials, params }) {
      await connector.applyLinuxBootstrapProfile(server, credentials, params.profile as BootstrapParams["profile"], credentials.username);
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { bundleHash?: string | null; user?: string } | undefined;
      return {
        bootstrapProfile: state.target.replace(/^bootstrap:/, ""),
        bootstrapApplied: state.value === "applied",
        ...(snapshot?.bundleHash ? { bootstrapBundleHash: snapshot.bundleHash } : {}),
        ...(snapshot?.user ? { bootstrapUser: snapshot.user } : {}),
      };
    },
  }),
];
