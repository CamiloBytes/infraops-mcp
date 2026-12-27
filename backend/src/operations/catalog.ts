import { z } from "zod";

const noWildcards = (value: string) => !/[\u0000-\u001f\u007f*?]/.test(value);
const protectedWindowsServices = new Set([
  "lsass", "csrss", "smss", "wininit", "winlogon", "services", "dcomlaunch", "rpcss", "samss", "lsm", "winmgmt", "eventlog", "schedule", "system",
]);
export function isProtectedWindowsService(name: string): boolean {
  return protectedWindowsServices.has(name.trim().toLowerCase());
}

const protectedWindowsProcesses = new Set([
  "system", "idle", "registry", "memory compression", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
  "services.exe", "lsass.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe",
]);
export function isProtectedWindowsProcess(name: string): boolean {
  return protectedWindowsProcesses.has(name.trim().toLowerCase());
}
const windowsProcessNameSchema = z.string().trim().min(1, "Indica el nombre del proceso.").max(260)
  .regex(/^[A-Za-z0-9_.() -]+$/, "El nombre del proceso contiene caracteres no permitidos.")
  .refine(noWildcards, "El nombre del proceso no puede contener comodines ni caracteres de control.")
  .refine((value) => !isProtectedWindowsProcess(value), "No se puede terminar un proceso crítico del sistema.");
const windowsProcessTerminateSchema = z.object({
  pid: z.number().int("El PID debe ser un entero.").min(1, "El PID debe ser mayor que cero.").max(2147483647, "El PID no es válido."),
  processName: windowsProcessNameSchema,
}).strict();
const windowsServiceNameSchema = z.string().trim().min(1, "Indica el nombre del servicio de Windows.").max(200)
  .regex(/^[A-Za-z0-9_.@$() -]+$/, "El nombre del servicio contiene caracteres no permitidos.")
  .refine(noWildcards, "El nombre del servicio no puede contener comodines ni caracteres de control.")
  .refine((value) => !isProtectedWindowsService(value), "No se puede operar sobre un servicio crítico del sistema.");

const firewallRuleNameSchema = z.string().trim().min(1, "Indica el nombre de la regla de firewall.").max(200).refine(noWildcards, "El nombre de la regla no puede contener comodines ni caracteres de control.");
const firewallRuleSchema = z.object({
  ruleName: firewallRuleNameSchema,
  enabled: z.boolean(),
}).strict();
const firewallRuleDeleteSchema = z.object({
  ruleName: firewallRuleNameSchema,
}).strict();
const firewallRuleUpdateSchema = z.object({
  ruleName: firewallRuleNameSchema,
  action: z.enum(["allow", "block"], { message: "La acción debe ser allow o block." }).optional(),
  profile: z.enum(["any", "domain", "private", "public"], { message: "El perfil debe ser any, domain, private o public." }).optional(),
}).strict().refine((value) => value.action !== undefined || value.profile !== undefined, {
  message: "Indica al menos una propiedad a modificar (action o profile).",
});
const firewallRuleCreateSchema = z.object({
  ruleName: firewallRuleNameSchema,
  direction: z.enum(["inbound", "outbound"], { message: "La dirección debe ser inbound o outbound." }),
  action: z.enum(["allow", "block"], { message: "La acción debe ser allow o block." }),
  protocol: z.enum(["tcp", "udp", "icmpv4"], { message: "El protocolo debe ser tcp, udp o icmpv4." }),
  localPort: z.string().trim().regex(/^\d{1,5}$/, "El puerto local debe ser un número entre 1 y 65535.").optional(),
  profile: z.enum(["any", "domain", "private", "public"], { message: "El perfil debe ser any, domain, private o public." }),
}).strict().superRefine((input, context) => {
  if (input.localPort !== undefined) {
    const port = Number(input.localPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      context.addIssue({ code: "custom", path: ["localPort"], message: "El puerto local debe estar entre 1 y 65535." });
    }
    if (input.protocol === "icmpv4") {
      context.addIssue({ code: "custom", path: ["localPort"], message: "ICMPv4 no usa puerto local." });
    }
  }
});

const scheduledTaskSchema = z.object({
  taskName: z.string().trim().min(1, "Indica el nombre de la tarea programada.").max(200).refine(noWildcards, "El nombre de la tarea no puede contener comodines ni caracteres de control."),
  taskPath: z.string().trim().min(1).max(260).refine((value) => value.startsWith("\\") && value.endsWith("\\") && !value.includes("..") && !/[\u0000-\u001f\u007f*?]/.test(value), "La ruta de la tarea debe ser absoluta y terminar en \\."),
  enabled: z.boolean(),
}).strict();
const scheduledTaskRunSchema = z.object({
  taskName: z.string().trim().min(1, "Indica el nombre de la tarea programada.").max(200).refine(noWildcards, "El nombre de la tarea no puede contener comodines ni caracteres de control."),
  taskPath: z.string().trim().min(1).max(260).refine((value) => value.startsWith("\\") && value.endsWith("\\") && !value.includes("..") && !/[\u0000-\u001f\u007f*?]/.test(value), "La ruta de la tarea debe ser absoluta y terminar en \\."),
}).strict();
const scheduledTaskRefSchema = scheduledTaskRunSchema;
const protectedWindowsPrograms = new Set([
  "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
  "rundll32.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe", "wmic.exe", "schtasks.exe",
]);
export function isProtectedWindowsProgram(program: string): boolean {
  const basename = program.split("\\").pop()?.trim().toLowerCase() ?? "";
  return protectedWindowsPrograms.has(basename);
}
const scheduledTaskProgramSchema = z.string().trim().min(4, "Indica la ruta absoluta del ejecutable .exe.").max(260, "La ruta del ejecutable no puede superar 260 caracteres.")
  .regex(/^[A-Za-z]:\\(?:[A-Za-z0-9_.@#$&+()\- ]+\\)*[A-Za-z0-9_.@#$&+()\- ]+\.exe$/, "Usa una ruta absoluta .exe válida sin comodines, comillas ni variables.")
  .refine((value) => !value.split("\\").some((part) => part === "." || part === ".." || part.trim() !== part), "La ruta no puede contener segmentos relativos ni espacios al borde.")
  .refine((value) => !isProtectedWindowsProgram(value), "No se permite ejecutar shells o utilidades de scripting no aprobadas.");
const scheduledTaskDefinitionSchema = z.object({
  taskName: z.string().trim().min(1, "Indica el nombre de la tarea programada.").max(200).refine(noWildcards, "El nombre de la tarea no puede contener comodines ni caracteres de control."),
  taskPath: z.string().trim().min(1).max(260).refine((value) => value.startsWith("\\") && value.endsWith("\\") && !value.includes("..") && !/[\u0000-\u001f\u007f*?]/.test(value), "La ruta de la tarea debe ser absoluta y terminar en \\."),
  program: scheduledTaskProgramSchema,
  arguments: z.string().trim().max(500, "Los argumentos no pueden superar 500 caracteres.").regex(/^[\x20-\x7E]*$/, "Los argumentos solo pueden contener caracteres imprimibles ASCII.").optional(),
  triggerType: z.enum(["startup", "daily"], { message: "El trigger debe ser startup o daily." }),
  startTime: z.string().trim().regex(/^([01]\d|2[0-3]):[0-5]\d$/, "La hora debe tener formato HH:MM (24 h).").optional(),
}).strict().superRefine((input, context) => {
  if (input.triggerType === "daily" && !input.startTime) {
    context.addIssue({ code: "custom", path: ["startTime"], message: "Indica la hora diaria en formato HH:MM." });
  }
  if (input.triggerType === "startup" && input.startTime) {
    context.addIssue({ code: "custom", path: ["startTime"], message: "La hora solo aplica al trigger daily." });
  }
});

const windowsServiceControlSchema = z.object({
  serviceName: windowsServiceNameSchema,
  action: z.enum(["start", "stop", "restart"], { message: "La acción debe ser start, stop o restart." }),
}).strict();

const windowsServiceStartModeSchema = z.object({
  serviceName: windowsServiceNameSchema,
  startupType: z.enum(["automatic", "manual", "disabled"], { message: "El tipo de inicio debe ser automatic, manual o disabled." }),
}).strict();

export const windowsLocalGroupSids = {
  remote_desktop_users: "S-1-5-32-555",
  remote_management_users: "S-1-5-32-580",
} as const;
export const windowsLocalGroupLabels: Record<keyof typeof windowsLocalGroupSids, string> = {
  remote_desktop_users: "Usuarios de escritorio remoto",
  remote_management_users: "Usuarios de administración remota",
};
const windowsLocalGroupSchema = z.object({
  group: z.enum(["remote_desktop_users", "remote_management_users"], { message: "Selecciona un grupo local permitido." }),
  member: z.string().trim().min(1, "Indica el usuario local.").max(64).regex(/^[A-Za-z0-9_.-]{1,64}$/, "Usa un nombre de usuario local válido sin dominio, rutas ni comodines."),
}).strict();

const protectedWindowsLocalUsers = new Set(["administrator", "guest", "defaultaccount", "wdagutilityaccount"]);
export function isProtectedWindowsLocalUser(name: string): boolean {
  return protectedWindowsLocalUsers.has(name.trim().toLowerCase());
}
const windowsLocalUserSchema = z.object({
  userName: z.string().trim().min(1, "Indica el nombre del usuario local.").max(64)
    .regex(/^[A-Za-z0-9_.-]{1,64}$/, "Usa un nombre de usuario local válido sin dominio, rutas ni comodines.")
    .refine((value) => !isProtectedWindowsLocalUser(value), "No se puede operar sobre una cuenta integrada protegida."),
  enabled: z.boolean(),
}).strict();

const windowsRdpSchema = z.object({
  enabled: z.boolean(),
}).strict();

const windowsUpdateInstallSchema = z.object({
  kbArticleIds: z.array(z.string().trim().regex(/^KB\d{5,8}$/i, "Cada actualización debe ser un KB válido (KB + 5 a 8 dígitos)."))
    .min(1, "Indica al menos una actualización KB.")
    .max(10, "No se pueden instalar más de 10 actualizaciones a la vez.")
    .refine((values) => new Set(values.map((value) => value.toUpperCase())).size === values.length, "No repitas identificadores KB."),
}).strict();

const windowsIisResourceNameSchema = z.string().trim().min(1, "Indica el nombre del recurso IIS.").max(200)
  .regex(/^[A-Za-z0-9_.() -]{1,200}$/, "El nombre del recurso IIS contiene caracteres no permitidos.")
  .refine(noWildcards, "El nombre del recurso IIS no puede contener comodines ni caracteres de control.");
const windowsIisSiteSchema = z.object({
  siteName: windowsIisResourceNameSchema,
  state: z.enum(["started", "stopped"], { message: "El estado debe ser started o stopped." }),
}).strict();
const windowsIisAppPoolSchema = z.object({
  appPoolName: windowsIisResourceNameSchema,
  state: z.enum(["started", "stopped"], { message: "El estado debe ser started o stopped." }),
}).strict();
const windowsIisAppPoolRecycleSchema = z.object({
  appPoolName: windowsIisResourceNameSchema,
}).strict();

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

const systemdUnitNameSchema = z.string().trim().min(1, "Indica el nombre de la unidad systemd.").max(120).regex(/^[A-Za-z0-9_.@:-]+\.service$/, "Usa un nombre de unidad .service válido sin rutas ni comodines.");
const systemdUnitSchema = z.object({
  unitName: systemdUnitNameSchema,
  enabled: z.boolean(),
}).strict();
const systemdActiveSchema = z.object({
  unitName: systemdUnitNameSchema,
  action: z.enum(["start", "stop", "restart", "reload"], { message: "La acción debe ser start, stop, restart o reload." }),
}).strict();

export const operationCatalog = [
  {
    id: "windows.firewall.rule.set_enabled",
    version: 1,
    title: "Activar o desactivar regla de firewall",
    description: "Cambia el estado habilitado de una regla de Windows Firewall existente. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    schema: firewallRuleSchema,
    summarize: (params: { ruleName: string; enabled: boolean }) => `${params.enabled ? "Activar" : "Desactivar"} regla de firewall "${params.ruleName}"`,
  },
  {
    id: "windows.firewall.rule.delete",
    version: 1,
    title: "Eliminar regla de firewall",
    description: "Elimina una regla existente de Windows Firewall guardando un snapshot previo para recrearla si falla la verificación. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    schema: firewallRuleDeleteSchema,
    summarize: (params: { ruleName: string }) => `Eliminar regla de firewall "${params.ruleName}"`,
  },
  {
    id: "windows.firewall.rule.update",
    version: 1,
    title: "Modificar acción o perfil de regla de firewall",
    description: "Cambia la acción (allow/block) o el perfil de una regla existente de Windows Firewall guardando snapshot para rollback. Protege puertos críticos de administración. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    schema: firewallRuleUpdateSchema,
    summarize: (params: { ruleName: string; action?: string; profile?: string }) => `Modificar regla de firewall "${params.ruleName}"${params.action ? ` a acción ${params.action}` : ""}${params.profile ? ` con perfil ${params.profile}` : ""}`,
  },
  {
    id: "windows.scheduled_task.set_enabled",
    version: 1,
    title: "Activar o desactivar tarea programada",
    description: "Cambia el estado habilitado de una tarea programada existente en Windows Server. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    schema: scheduledTaskSchema,
    summarize: (params: { taskName: string; taskPath: string; enabled: boolean }) => `${params.enabled ? "Activar" : "Desactivar"} tarea "${params.taskPath}${params.taskName}"`,
  },
  {
    id: "windows.scheduled_task.run",
    version: 1,
    title: "Ejecutar tarea programada ahora",
    description: "Inicia inmediatamente una tarea programada existente y habilitada con Start-ScheduledTask. No es reversible: no se puede deshacer una ejecución ya iniciada. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    schema: scheduledTaskRunSchema,
    summarize: (params: { taskName: string; taskPath: string }) => `Ejecutar ahora tarea "${params.taskPath}${params.taskName}"`,
  },
  {
    id: "windows.scheduled_task.create",
    version: 1,
    title: "Crear tarea programada",
    description: "Crea una tarea programada en Windows ejecutada como SYSTEM con trigger startup o daily y ejecutable .exe validado (sin shells ni scripting). Requiere aprobación crítica de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    schema: scheduledTaskDefinitionSchema,
    summarize: (params: { taskPath: string; taskName: string; program: string; triggerType: string; startTime?: string }) => `Crear tarea "${params.taskPath}${params.taskName}" (${params.triggerType}${params.startTime ? ` ${params.startTime}` : ""}) con ${params.program}`,
  },
  {
    id: "windows.scheduled_task.update",
    version: 1,
    title: "Actualizar tarea programada",
    description: "Actualiza acción y trigger de una tarea programada existente usando SYSTEM, guardando snapshot XML para rollback. Ejecutable .exe validado sin shells ni scripting. Requiere aprobación crítica.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    schema: scheduledTaskDefinitionSchema,
    summarize: (params: { taskPath: string; taskName: string; program: string; triggerType: string; startTime?: string }) => `Actualizar tarea "${params.taskPath}${params.taskName}" (${params.triggerType}${params.startTime ? ` ${params.startTime}` : ""}) con ${params.program}`,
  },
  {
    id: "windows.scheduled_task.delete",
    version: 1,
    title: "Eliminar tarea programada",
    description: "Elimina una tarea programada existente guardando snapshot XML y restaurándola si falla la eliminación/verificación. Requiere aprobación crítica de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    schema: scheduledTaskRefSchema,
    summarize: (params: { taskPath: string; taskName: string }) => `Eliminar tarea "${params.taskPath}${params.taskName}"`,
  },
  {
    id: "windows.update.install",
    version: 1,
    title: "Instalar actualizaciones Windows por KB",
    description: "Busca actualizaciones pendientes de Windows Update/WSUS por KB, las descarga e instala con Windows Update Agent y verifica su instalación. Puede requerir reinicio y no es reversible. Requiere aprobación crítica.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 900_000,
    maxAttempts: 1,
    schema: windowsUpdateInstallSchema,
    summarize: (params: { kbArticleIds: string[] }) => `Instalar actualizaciones ${params.kbArticleIds.join(", ")}`,
  },
  {
    id: "windows.service.control",
    version: 1,
    title: "Iniciar, detener o reiniciar servicio de Windows",
    description: "Ejecuta Start-Service/Stop-Service/Restart-Service sobre un servicio existente, verifica el estado posterior y revierte si falla. Bloquea servicios críticos del sistema. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 45_000,
    maxAttempts: 1,
    schema: windowsServiceControlSchema,
    summarize: (params: { serviceName: string; action: string }) => `Ejecutar ${params.action} sobre servicio "${params.serviceName}"`,
  },
  {
    id: "windows.service.set_start_mode",
    version: 1,
    title: "Cambiar modo de inicio de servicio de Windows",
    description: "Cambia el tipo de inicio de un servicio existente (automático, manual o deshabilitado) mediante Set-Service, con verificación y rollback. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    schema: windowsServiceStartModeSchema,
    summarize: (params: { serviceName: string; startupType: string }) => `Cambiar inicio de servicio "${params.serviceName}" a ${params.startupType}`,
  },
  {
    id: "windows.firewall.rule.create",
    version: 1,
    title: "Crear regla de firewall",
    description: "Crea una regla entrante o saliente de Windows Firewall con parámetros estructurados. Si falla la verificación posterior, elimina la regla creada. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    schema: firewallRuleCreateSchema,
    summarize: (params: { ruleName: string; direction: string; action: string; protocol: string; localPort?: string; profile: string }) => `Crear regla de firewall "${params.ruleName}" (${params.direction}/${params.action} ${params.protocol}${params.localPort ? ` ${params.localPort}` : ""}, perfil ${params.profile})`,
  },
  {
    id: "windows.local_group.member.add",
    version: 1,
    title: "Agregar usuario local a grupo permitido",
    description: "Agrega un usuario local a un grupo local no crítico (Usuarios de escritorio remoto o Usuarios de administración remota) usando su SID, con verificación y rollback. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    schema: windowsLocalGroupSchema,
    summarize: (params: { group: keyof typeof windowsLocalGroupSids; member: string }) => `Agregar "${params.member}" a ${windowsLocalGroupLabels[params.group]}`,
  },
  {
    id: "windows.local_group.member.remove",
    version: 1,
    title: "Quitar usuario local de grupo permitido",
    description: "Quita un usuario local de un grupo local no crítico (Usuarios de escritorio remoto o Usuarios de administración remota) usando su SID, con verificación y rollback. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    schema: windowsLocalGroupSchema,
    summarize: (params: { group: keyof typeof windowsLocalGroupSids; member: string }) => `Quitar "${params.member}" de ${windowsLocalGroupLabels[params.group]}`,
  },
  {
    id: "windows.local_user.set_enabled",
    version: 1,
    title: "Habilitar o deshabilitar usuario local",
    description: "Habilita o deshabilita una cuenta de usuario local existente, con verificación y rollback. Bloquea cuentas integradas protegidas. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    schema: windowsLocalUserSchema,
    summarize: (params: { userName: string; enabled: boolean }) => `${params.enabled ? "Habilitar" : "Deshabilitar"} usuario local "${params.userName}"`,
  },
  {
    id: "windows.rdp.set_enabled",
    version: 1,
    title: "Habilitar o deshabilitar Escritorio remoto (RDP)",
    description: "Modifica el valor allowlist fDenyTSConnections del Registro de Windows para habilitar o deshabilitar RDP, con verificación y rollback. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    schema: windowsRdpSchema,
    summarize: (params: { enabled: boolean }) => `${params.enabled ? "Habilitar" : "Deshabilitar"} Escritorio remoto (RDP)`,
  },
  {
    id: "windows.iis.site.set_state",
    version: 1,
    title: "Iniciar o detener sitio IIS",
    description: "Inicia o detiene un sitio de IIS existente usando WebAdministration, con verificación y rollback al estado anterior. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 45_000,
    maxAttempts: 2,
    schema: windowsIisSiteSchema,
    summarize: (params: { siteName: string; state: string }) => `${params.state === "started" ? "Iniciar" : "Detener"} sitio IIS "${params.siteName}"`,
  },
  {
    id: "windows.process.terminate",
    version: 1,
    title: "Terminar proceso de Windows",
    description: "Termina por PID un proceso existente verificando que el nombre coincida y bloqueando procesos críticos del sistema. No es reversible. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    schema: windowsProcessTerminateSchema,
    summarize: (params: { pid: number; processName: string }) => `Terminar proceso "${params.processName}" (PID ${params.pid})`,
  },
  {
    id: "windows.iis.app_pool.set_state",
    version: 1,
    title: "Iniciar o detener pool de aplicaciones IIS",
    description: "Inicia o detiene un pool de aplicaciones IIS existente usando WebAdministration, con verificación y rollback al estado anterior. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 45_000,
    maxAttempts: 2,
    schema: windowsIisAppPoolSchema,
    summarize: (params: { appPoolName: string; state: string }) => `${params.state === "started" ? "Iniciar" : "Detener"} pool IIS "${params.appPoolName}"`,
  },
  {
    id: "windows.iis.app_pool.recycle",
    version: 1,
    title: "Reciclar pool de aplicaciones IIS",
    description: "Recicla un pool de aplicaciones IIS actualmente iniciado con Restart-WebAppPool. No es reversible: los procesos de trabajo del pool se reinician. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 45_000,
    maxAttempts: 1,
    schema: windowsIisAppPoolRecycleSchema,
    summarize: (params: { appPoolName: string }) => `Reciclar pool IIS "${params.appPoolName}"`,
  },
  {
    id: "linux.sysctl.set",
    version: 1,
    title: "Cambiar parámetro sysctl permitido",
    description: "Modifica un parámetro del kernel de la allowlist mediante sysctl, con verificación y rollback. Requiere aprobación de otra persona.",
    os: "linux" as const,
    connector: "ssh" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    schema: sysctlSchema,
    summarize: (params: { key: string; value: string }) => `Cambiar ${params.key} a ${params.value}`,
  },
  {
    id: "linux.systemd.unit.set_enabled",
    version: 1,
    title: "Habilitar o deshabilitar unidad systemd",
    description: "Ejecuta systemctl enable/disable sobre una unidad .service existente con estado reversible (enabled/disabled). Requiere aprobación de otra persona.",
    os: "linux" as const,
    connector: "ssh" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    schema: systemdUnitSchema,
    summarize: (params: { unitName: string; enabled: boolean }) => `${params.enabled ? "Habilitar" : "Deshabilitar"} unidad ${params.unitName}`,
  },
  {
    id: "linux.systemd.unit.set_active",
    version: 1,
    title: "Iniciar, detener o recargar unidad systemd",
    description: "Ejecuta systemctl start/stop/restart/reload sobre una unidad .service activa o inactiva, verifica el estado posterior y revierte si falla. Requiere aprobación de otra persona.",
    os: "linux" as const,
    connector: "ssh" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 45_000,
    maxAttempts: 1,
    schema: systemdActiveSchema,
    summarize: (params: { unitName: string; action: string }) => `Ejecutar systemctl ${params.action} sobre ${params.unitName}`,
  },
] as const;

export type OperationId = (typeof operationCatalog)[number]["id"];
export type OperationDefinition = (typeof operationCatalog)[number];

export function getOperationDefinition(id: string): OperationDefinition | null {
  return operationCatalog.find((operation) => operation.id === id) ?? null;
}

export function operationSupportsRollback(id: string): boolean {
  return id !== "windows.scheduled_task.run"
    && id !== "windows.iis.app_pool.recycle"
    && id !== "windows.process.terminate"
    && id !== "windows.update.install";
}
