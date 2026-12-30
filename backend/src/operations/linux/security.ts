import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";
import { linuxSelinuxBooleans } from "../../connectors/linux-security.js";
import type { LinuxApparmorMode, LinuxSelinuxMode } from "../../interfaces/server-connector.js";

const selinuxModeSchema = z.object({
  mode: z.enum(["enforcing", "permissive"], { message: "El modo SELinux debe ser enforcing o permissive." }),
}).strict();

const selinuxBooleanSchema = z.object({
  boolean: z.enum(linuxSelinuxBooleans, { message: "El booleano SELinux no está en la allowlist permitida." }),
  enabled: z.boolean(),
}).strict();

const apparmorProfileSchema = z.object({
  profile: z.string().trim().min(1, "Indica el perfil AppArmor.").max(200, "El perfil AppArmor es demasiado largo.")
    .regex(/^[A-Za-z0-9_./:@+-]+$/, "Usa un nombre de perfil AppArmor válido."),
  mode: z.enum(["enforce", "complain"], { message: "El modo AppArmor debe ser enforce o complain." }),
}).strict();

type SelinuxModeParams = { mode: LinuxSelinuxMode };
type SelinuxBooleanParams = { boolean: string; enabled: boolean };
type ApparmorProfileParams = { profile: string; mode: LinuxApparmorMode };

export const linuxSecurityOperations = [
  defineOperation({
    id: "linux.selinux.mode.set",
    version: 1,
    title: "Cambiar modo de SELinux",
    description: "Cambia SELinux entre enforcing y permissive mediante el helper root controlado, verifica el modo observado y revierte al modo anterior si falla. Requiere aprobación crítica.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: selinuxModeSchema,
    summarize: (params: SelinuxModeParams) => `Cambiar SELinux a modo ${params.mode}`,
    connectorCapability: "linux.security",
    examples: [{ mode: "permissive" }, { mode: "enforcing" }],
    warnings: [
      "Cambiar SELinux a permissive reduce el control de seguridad del servidor.",
      "Solo se permite en servidores con SELinux activo; si no está disponible el preflight lo rechaza.",
    ],
    async readState({ connector, server, credentials }) {
      const state = await connector.getLinuxSelinuxModeState(server, credentials);
      const value = state.mode ?? "unavailable";
      return {
        value,
        target: "selinux:mode",
        snapshot: { available: state.available, mode: state.mode },
      };
    },
    requestedValue: (params) => String(params.mode),
    validateState(state, { params }) {
      const snapshot = state.snapshot as { available?: boolean; mode?: string | null } | undefined;
      const current = snapshot?.mode;
      if (snapshot?.available !== true || (current !== "enforcing" && current !== "permissive")) {
        failPrecondition("SELinux no está habilitado en el servidor (modo enforcing o permissive)");
      }
      if (current === params.mode) failPrecondition(`SELinux ya está en modo ${params.mode}`);
    },
    async apply({ connector, server, credentials }, value) {
      await connector.setLinuxSelinuxMode(server, credentials, value as LinuxSelinuxMode);
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { available?: boolean } | undefined;
      return { ...(snapshot?.available !== undefined ? { selinuxAvailable: snapshot.available } : {}), selinuxMode: state.value };
    },
  }),
  defineOperation({
    id: "linux.selinux.boolean.set",
    version: 1,
    title: "Cambiar booleano SELinux permitido",
    description: "Activa o desactiva un booleano SELinux de la allowlist con persistencia, mediante el helper root controlado, verifica el valor observado y revierte si falla. Requiere aprobación crítica.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: selinuxBooleanSchema,
    summarize: (params: SelinuxBooleanParams) => `${params.enabled ? "Activar" : "Desactivar"} booleano SELinux ${params.boolean}`,
    connectorCapability: "linux.security",
    examples: [{ boolean: "httpd_can_network_connect", enabled: true }],
    warnings: [
      "Los booleanos SELinux amplían o restringen capacidades de servicios; revisa el impacto antes de aprobar.",
      "El cambio se aplica de forma persistente con setsebool -P y solo acepta booleanos de la allowlist.",
    ],
    async readState({ connector, server, credentials, params }) {
      const name = String(params.boolean);
      const state = await connector.getLinuxSelinuxBooleanState(server, credentials, name);
      const value = state.enabled === true ? "on" : state.enabled === false ? "off" : "unavailable";
      return {
        value,
        target: `selinux:boolean:${name}`,
        snapshot: { available: state.available, exists: state.exists, enabled: state.enabled, boolean: name },
      };
    },
    requestedValue: (params) => params.enabled === true ? "on" : "off",
    validateState(state, { params }) {
      const snapshot = state.snapshot as { available?: boolean; exists?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("SELinux no está habilitado en el servidor");
      if (snapshot.exists !== true) failPrecondition("El booleano SELinux no existe en el servidor");
      const requested = params.enabled === true ? "on" : "off";
      if (state.value === requested) failPrecondition(`El booleano SELinux ya está en ${requested}`);
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxSelinuxBoolean(server, credentials, String(params.boolean), value === "on");
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { boolean?: string } | undefined;
      return {
        ...(snapshot?.boolean ? { selinuxBoolean: snapshot.boolean } : {}),
        selinuxBooleanValue: state.value,
      };
    },
  }),
  defineOperation({
    id: "linux.apparmor.profile.set_mode",
    version: 1,
    title: "Cambiar modo de perfil AppArmor",
    description: "Cambia un perfil AppArmor existente entre enforce y complain mediante el helper root controlado, verifica el modo observado y revierte si falla. Requiere aprobación crítica.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: apparmorProfileSchema,
    summarize: (params: ApparmorProfileParams) => `Poner perfil AppArmor ${params.profile} en modo ${params.mode}`,
    connectorCapability: "linux.security",
    examples: [{ profile: "docker-default", mode: "complain" }],
    warnings: [
      "Poner un perfil en complain reduce temporalmente el bloqueo de AppArmor para ese perfil.",
      "Solo se permite sobre perfiles AppArmor existentes; si AppArmor o las utilidades no están disponibles el preflight falla.",
    ],
    async readState({ connector, server, credentials, params }) {
      const profile = String(params.profile);
      const state = await connector.getLinuxApparmorProfileState(server, credentials, profile);
      const value = state.mode ?? "unavailable";
      return {
        value,
        target: `apparmor:profile:${profile}`,
        snapshot: { available: state.available, exists: state.exists, mode: state.mode, profile, manageable: state.manageable },
      };
    },
    requestedValue: (params) => String(params.mode),
    validateState(state, { params }) {
      const snapshot = state.snapshot as { available?: boolean; exists?: boolean; mode?: string | null; manageable?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("AppArmor no está disponible en el servidor");
      if (snapshot?.manageable !== true) failPrecondition("Las utilidades aa-enforce/aa-complain no están instaladas en el servidor; instala apparmor-utils");
      if (snapshot.exists !== true) failPrecondition("El perfil AppArmor no existe en el servidor");
      if (state.value === params.mode) failPrecondition(`El perfil AppArmor ya está en modo ${params.mode}`);
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxApparmorProfileMode(server, credentials, String(params.profile), value as LinuxApparmorMode);
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { profile?: string } | undefined;
      return {
        ...(snapshot?.profile ? { apparmorProfile: snapshot.profile } : {}),
        apparmorMode: state.value,
      };
    },
  }),
];
