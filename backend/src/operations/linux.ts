import { z } from "zod";
import { defineOperation, failPrecondition } from "./controlled-operation.js";

const sysctlAllowlist = {
  "net.ipv4.ip_forward": { min: 0, max: 1 },
  "net.ipv4.tcp_syncookies": { min: 0, max: 1 },
  "net.ipv4.conf.all.rp_filter": { min: 0, max: 2 },
  "vm.swappiness": { min: 0, max: 100 },
  "net.core.somaxconn": { min: 128, max: 65535 },
  "fs.file-max": { min: 1000, max: 2147483647 },
} as const;
const sysctlKeys = Object.keys(sysctlAllowlist) as [keyof typeof sysctlAllowlist, ...Array<keyof typeof sysctlAllowlist>];
const sysctlSchema = z.object({
  key: z.enum(sysctlKeys),
  value: z.string().trim().regex(/^\d{1,10}$/, "El valor sysctl debe ser un entero positivo."),
}).strict().superRefine((input, context) => {
  const bounds = sysctlAllowlist[input.key];
  const numeric = Number(input.value);
  if (!Number.isInteger(numeric) || numeric < bounds.min || numeric > bounds.max) {
    context.addIssue({ code: "custom", path: ["value"], message: `El valor para ${input.key} debe estar entre ${bounds.min} y ${bounds.max}.` });
  }
});

const systemdUnitNameSchema = z.string().trim().min(1, "Indica el nombre de la unidad systemd.").max(120).regex(/^[A-Za-z0-9_.@:-]+\.(service|timer|socket)$/, "Usa un nombre de unidad .service válido sin rutas ni comodines.");
const systemdUnitSchema = z.object({
  unitName: systemdUnitNameSchema,
  enabled: z.boolean(),
}).strict();
const systemdActiveSchema = z.object({
  unitName: systemdUnitNameSchema,
  action: z.enum(["start", "stop", "restart", "reload"], { message: "La acción debe ser start, stop, restart o reload." }),
}).strict();

const systemdMaskedSchema = z.object({ unitName: systemdUnitNameSchema, masked: z.boolean() }).strict();
const cronJobSchema = z.object({
  name: z.string().trim().regex(/^[a-z0-9][a-z0-9_-]{0,31}$/, "El nombre cron debe usar minúsculas, números, guion o guion bajo."),
  enabled: z.boolean(),
  schedule: z.string().trim().min(1).max(100).regex(/^([0-9*/,-]+[ \t]+){4}[0-9*/,-]+$/, "La expresión cron debe tener 5 campos válidos.").optional(),
  user: z.string().trim().regex(/^[a-z_][a-z0-9_.-]{0,31}$/, "El usuario cron no es válido.").optional(),
  command: z.string().trim().min(1).max(500).regex(/^\/[A-Za-z0-9_./@%+=:,-]+([ \t]+[A-Za-z0-9_./@%+=:,-]+)*$/, "El comando debe ser una ruta absoluta sin metacaracteres de shell.").optional(),
}).strict().superRefine((value, context) => {
  if (!value.enabled) return;
  if (!value.schedule) context.addIssue({ code: "custom", path: ["schedule"], message: "Indica la expresión cron." });
  if (!value.user) context.addIssue({ code: "custom", path: ["user"], message: "Indica el usuario no root." });
  if (!value.command) context.addIssue({ code: "custom", path: ["command"], message: "Indica el comando." });
});
const kernelModuleSchema = z.object({
  module: z.enum(["8021q", "bonding", "br_netfilter", "bridge", "dummy", "loop", "nf_conntrack", "overlay", "vxlan", "wireguard"], { message: "El módulo de kernel no está en la allowlist." }),
  loaded: z.boolean(),
}).strict();

export const linuxOperations = [
  defineOperation({
    id: "linux.sysctl.set",
    version: 1,
    title: "Cambiar parámetro sysctl permitido",
    description: "Modifica un parámetro del kernel de la allowlist mediante sysctl, con verificación y rollback. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    supportsRollback: true,
    schema: sysctlSchema,
    summarize: (params: { key: string; value: string }) => `Cambiar ${params.key} a ${params.value}`,
    connectorCapability: "linux.sysctl",
    async readState({ connector, server, credentials, params }) {
      const key = String(params.key);
      const state = await connector.getSysctlValue(server, credentials, key);
      return { value: state.value, target: `sysctl:${key}` };
    },
    requestedValue: (params) => String(params.value),
    async apply({ connector, server, credentials, params }, value) {
      await connector.setSysctlValue(server, credentials, String(params.key), String(value));
    },
  }),
  defineOperation({
    id: "linux.systemd.unit.set_enabled",
    version: 1,
    title: "Habilitar o deshabilitar unidad systemd",
    description: "Ejecuta systemctl enable/disable sobre una unidad .service existente con estado reversible (enabled/disabled). Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    supportsRollback: true,
    schema: systemdUnitSchema,
    summarize: (params: { unitName: string; enabled: boolean }) => `${params.enabled ? "Habilitar" : "Deshabilitar"} unidad ${params.unitName}`,
    connectorCapability: "linux.systemd",
    examples: [{ unitName: "nginx.service", enabled: true }],
    async readState({ connector, server, credentials, params }) {
      const unitName = String(params.unitName);
      const state = await connector.getSystemdUnitEnabledState(server, credentials, unitName);
      if (!["enabled", "disabled"].includes(state.state)) {
        throw new Error(`La unidad ${unitName} está en estado ${state.state} y no se puede activar/desactivar de forma reversible`);
      }
      return { value: state.enabled, target: `systemd:${unitName}` };
    },
    requestedValue: (params) => Boolean(params.enabled),
    async apply({ connector, server, credentials, params }, value) {
      await connector.setSystemdUnitEnabled(server, credentials, String(params.unitName), value === true);
    },
  }),
  defineOperation({
    id: "linux.systemd.unit.set_active",
    version: 1,
    title: "Iniciar, detener o recargar unidad systemd",
    description: "Ejecuta systemctl start/stop/restart/reload sobre una unidad .service activa o inactiva, verifica el estado posterior y revierte si falla. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 45_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: systemdActiveSchema,
    summarize: (params: { unitName: string; action: string }) => `Ejecutar systemctl ${params.action} sobre ${params.unitName}`,
    connectorCapability: "linux.systemd",
    examples: [{ unitName: "nginx.service", action: "restart" }],
    async readState({ connector, server, credentials, params }) {
      const unitName = String(params.unitName);
      const state = await connector.getSystemdUnitActiveState(server, credentials, unitName);
      if (!["active", "inactive"].includes(state.state)) {
        throw new Error(`La unidad ${unitName} está en estado ${state.state} y no se puede operar de forma reversible`);
      }
      if (params.action === "reload" && !state.active) {
        throw new Error(`No se puede recargar la unidad ${unitName} porque no está activa`);
      }
      return { value: state.active, target: `systemd:${unitName}` };
    },
    requestedValue: (params) => String(params.action) !== "stop",
    async apply({ connector, server, credentials, params }, value, options) {
      const action = options.revert ? (value === true ? "start" : "stop") : String(params.action);
      if (action !== "start" && action !== "stop" && action !== "restart" && action !== "reload") throw new Error("Acción systemd no válida");
      await connector.setSystemdUnitActive(server, credentials, String(params.unitName), action);
    },
  }),
  defineOperation({
    id: "linux.systemd.unit.set_masked",
    version: 1,
    title: "Enmascarar o desenmascarar unidad systemd",
    description: "Ejecuta systemctl mask/unmask sobre una unidad .service/.timer/.socket, verifica el estado y revierte si falla. Requiere aprobación crítica.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 30_000, maxAttempts: 1, supportsRollback: true,
    schema: systemdMaskedSchema,
    summarize: (params: { unitName: string; masked: boolean }) => `${params.masked ? "Enmascarar" : "Desenmascarar"} unidad ${params.unitName}`,
    connectorCapability: "linux.systemd",
    examples: [{ unitName: "nginx.service", masked: false }],
    warnings: ["Enmascarar una unidad impide iniciarla incluso manualmente hasta desenmascararla.", "Solo aplica a unidades .service, .timer o .socket existentes."],
    async readState({ connector, server, credentials, params }) {
      const unitName = String(params.unitName);
      const state = await connector.getSystemdUnitMaskedState(server, credentials, unitName);
      return { value: state.masked, target: `systemd:${unitName}`, snapshot: { state: state.state } };
    },
    requestedValue: (params) => Boolean(params.masked),
    validateState(state, { params }) {
      const snapshot = state.snapshot as { state?: string } | undefined;
      if (snapshot?.state === "not-found") failPrecondition("La unidad systemd no existe en el servidor");
      if (state.value === Boolean(params.masked)) failPrecondition(params.masked ? "La unidad ya está enmascarada" : "La unidad ya está desenmascarada");
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setSystemdUnitMasked(server, credentials, String(params.unitName), value === true);
    },
    resultExtras: (state) => ({ systemdMasked: state.value === true }),
  }),
  defineOperation({
    id: "linux.kernel.module.set",
    version: 1,
    title: "Cargar o descargar módulo de kernel permitido",
    description: "Carga o descarga un módulo de kernel de la allowlist mediante el helper root controlado, verifica su estado en /sys/module y revierte si falla. Requiere aprobación crítica.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 30_000, maxAttempts: 1, supportsRollback: true,
    schema: kernelModuleSchema,
    summarize: (params: { module: string; loaded: boolean }) => `${params.loaded ? "Cargar" : "Descargar"} módulo ${params.module}`,
    connectorCapability: "linux.kernel",
    examples: [{ module: "dummy", loaded: true }],
    warnings: ["Cargar o descargar módulos de kernel puede afectar la red o el almacenamiento del servidor.", "Solo se aceptan módulos de la allowlist; el helper usa modprobe fijo y verifica /sys/module."],
    async readState({ connector, server, credentials, params }) {
      const name = String(params.module);
      const state = await connector.getLinuxKernelModuleState(server, credentials, name);
      return { value: state.loaded, target: `kernel_module:${name}`, snapshot: { available: state.available } };
    },
    requestedValue: (params) => Boolean(params.loaded),
    validateState(state, { params }) {
      const snapshot = state.snapshot as { available?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("El helper de módulos de kernel o modprobe no están disponibles en el servidor");
      if (state.value === Boolean(params.loaded)) failPrecondition(params.loaded ? "El módulo ya está cargado" : "El módulo no está cargado");
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxKernelModuleState(server, credentials, String(params.module), value === true);
    },
    resultExtras: (state) => ({ kernelModuleLoaded: state.value === true }),
  }),
  defineOperation({
    id: "linux.cron.job.set",
    version: 1,
    title: "Publicar o retirar trabajo cron Linux",
    description: "Crea o retira un archivo administrado /etc/cron.d/infraops-<nombre> con una expresión cron, usuario no root y comando sin metacaracteres de shell; verifica y restaura el archivo previo si falla. Requiere aprobación crítica.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 30_000, maxAttempts: 1, supportsRollback: true,
    schema: cronJobSchema,
    summarize: (params: { name: string; enabled: boolean; schedule?: string; user?: string; command?: string }) => params.enabled ? `Crear cron ${params.name}: ${params.schedule} ${params.user} ${params.command}` : `Retirar cron ${params.name}`,
    connectorCapability: "linux.cron",
    examples: [{ name: "demo", enabled: true, schedule: "0 3 * * *", user: "cparra", command: "/usr/bin/true" }],
    warnings: ["Un trabajo cron se ejecuta periódicamente en el servidor; revisa comando, usuario y frecuencia.", "Solo se permite un usuario local no root, comando con ruta absoluta y sin metacaracteres de shell; cron debe estar instalado."],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxCronJobState(server, credentials, String(params.name));
      return { value: state.present ? "present" : "absent", target: `cron_job:${state.name}`, snapshot: { available: state.available, present: state.present, content: state.content } };
    },
    requestedValue: (params) => params.enabled === true ? "present" : "absent",
    validateState(state, { params }) {
      const s = state.snapshot as { available?: boolean } | undefined;
      if (s?.available !== true) failPrecondition("cron no está disponible en el servidor");
      if (params.enabled === true && String(params.user) === "root") failPrecondition("No se permite programar trabajos cron como root; usa un usuario local no root");
      if (params.enabled === true && state.value === "present") failPrecondition("Ya existe un trabajo cron con ese nombre; retíralo antes de recrearlo");
      if (params.enabled === false && state.value !== "present") failPrecondition("El trabajo cron no existe");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const s = options.snapshot as { present?: boolean; content?: string | null } | undefined;
      if (options.revert) {
        await connector.restoreLinuxCronJob(server, credentials, String(params.name), s?.present && s.content ? s.content : null);
        return;
      }
      if (params.enabled === true) {
        await connector.setLinuxCronJob(server, credentials, String(params.name), { schedule: String(params.schedule), user: String(params.user), command: String(params.command) });
      } else {
        await connector.restoreLinuxCronJob(server, credentials, String(params.name), null);
      }
    },
    resultExtras: (state) => ({ cronJobState: state.value }),
  }),
];
