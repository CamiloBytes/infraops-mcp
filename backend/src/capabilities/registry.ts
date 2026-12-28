import { z } from "zod";
import { can } from "../services/authorization-service.js";
import {
  accessSchema,
  aclEntrySchema,
  approvedPowerShellRunFields,
  adminCommandIdSchema,
  auditSearchSchema,
  diagnosticLogSchema,
  diagnosticProcessSchema,
  fileContentSchema as textFileContentSchema,
  fileDestinationSchema,
  fileDirectorySchema,
  fileSearchSchema,
  groupSchema,
  inventoryLimitSchema,
  modeSchema,
  networkProbeFields,
  operationPreviewFields,
  operationRequestFields,
  operationRequestIdSchema,
  ownerSchema,
  packageQuerySchema,
  pathInputSchema,
  principalSchema,
  searchLogsSchema,
  serverIdSchema,
  serviceActionSchema,
  serviceNameSchema,
  shareNameSchema,
  uuidSchema,
  windowsEventExportFields,
} from "../validation/inputs.js";
import { defineCapability, type RegisteredCapability } from "./contract.js";

const fileNameSchema = z.string().min(1).max(128);
const fileContentSchema = z.string().max(1024 * 1024);

export const capabilities: readonly RegisteredCapability[] = [
  defineCapability({
    name: "cloud.instances",
    description: "Lista instancias AWS y Azure importadas dentro de tu alcance. Sus ID se usan en acciones cloud.",
    permission: "cloud:read",
    inputSchema: {},
    errorMessage: "No se pudo consultar el inventario cloud",
    handler: async (_args, { user, cloud }) => cloud.list(user),
  }),
  defineCapability({
    name: "cloud.refresh",
    description: "Actualiza el estado de una instancia AWS o Azure autorizada.",
    permission: "cloud:read",
    inputSchema: { instanceId: uuidSchema },
    errorMessage: "No se pudo actualizar la instancia",
    handler: async ({ instanceId }, { user, cloud }) => cloud.refresh(user, instanceId),
  }),
  defineCapability({
    name: "cloud.request_action",
    description: "Solicita encender, apagar o reiniciar una instancia. stop en Azure detiene y desasigna. Otra persona debe aprobar en el panel.",
    permission: "cloud:request",
    inputSchema: { instanceId: uuidSchema, action: serviceActionSchema },
    errorMessage: "No se pudo solicitar la operación cloud",
    handler: async ({ instanceId, action }, { user, cloud }) => cloud.request(user, instanceId, action),
  }),
  defineCapability({
    name: "cloud.actions",
    description: "Consulta el estado de las solicitudes cloud visibles para tu cuenta.",
    permission: "cloud:read",
    inputSchema: {},
    errorMessage: "No se pudieron consultar las solicitudes cloud",
    handler: async (_args, { user, cloud }) => cloud.listRequests(user),
  }),

  defineCapability({
    name: "servers.list",
    description: "Lista los servidores a los que tu usuario tiene acceso.",
    permission: "servers:read",
    inputSchema: {},
    errorMessage: "No se pudieron listar los servidores",
    handler: async (_args, { user, infrastructure }) => infrastructure.listServers(user),
  }),
  defineCapability({
    name: "servers.health",
    description: "Consulta estado, uso de CPU, memoria, disco y tiempo activo de un servidor autorizado.",
    permission: "servers:health",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudo consultar el servidor",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.serverHealth(user, serverId),
  }),
  defineCapability({
    name: "services.list",
    description: "Lista los servicios del servidor autorizado.",
    permission: "services:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar los servicios",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.listServices(user, serverId),
  }),

  defineCapability({
    name: "servers.list_files",
    description: "Lista archivos regulares directamente publicados en /var/www/infraops-demo. No incluye enlaces simbólicos ni archivos ocultos.",
    permission: "servers:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron listar los archivos publicados",
    handler: async ({ serverId }, { user, infrastructure, requestId }) => infrastructure.listServerFiles(user, serverId, requestId),
  }),
  defineCapability({
    name: "servers.download_file",
    description: "Descarga como Base64 un archivo regular dentro de /var/www/infraops-demo, con un máximo de 1 MiB.",
    permission: "servers:read",
    inputSchema: { serverId: serverIdSchema, fileName: fileNameSchema },
    errorMessage: "No se pudo descargar el archivo",
    handler: async ({ serverId, fileName }, { user, infrastructure, requestId }) => {
      const file = await infrastructure.downloadServerFile(user, serverId, fileName, requestId);
      return { fileName: file.fileName, size: file.size, encoding: "base64", content: file.content.toString("base64") };
    },
  }),
  defineCapability({
    name: "servers.write_file",
    description: "Escribe UTF-8 de forma atómica únicamente en index.html dentro de /var/www/infraops-demo. Máximo 1 MiB.",
    permission: "servers:write",
    inputSchema: { serverId: serverIdSchema, fileName: z.literal("index.html"), content: fileContentSchema },
    errorMessage: "No se pudo escribir el archivo",
    handler: async ({ serverId, fileName, content }, { user, infrastructure, requestId }) =>
      infrastructure.writeServerFile(user, serverId, fileName, content, requestId),
  }),
  defineCapability({
    name: "servers.deploy",
    description: "Valida y publica un documento HTML revisado en index.html dentro de /var/www/infraops-demo; no ejecuta comandos en el servidor. nginx servirá el HTML al navegador. Máximo 1 MiB.",
    permission: "servers:write",
    inputSchema: { serverId: serverIdSchema, html: fileContentSchema },
    errorMessage: "No se pudo publicar el documento",
    handler: async ({ serverId, html }, { user, infrastructure, requestId }) =>
      infrastructure.deployServerFile(user, serverId, html, requestId),
  }),
  defineCapability({
    name: "servers.run_command",
    description: "Ejecuta una operación enumerada de administración nginx/sistema. Solo Root/Admin con servers:exec; no admite comandos ni argumentos libres.",
    permission: "servers:exec",
    inputSchema: { serverId: serverIdSchema, command: adminCommandIdSchema },
    errorMessage: "No se pudo ejecutar la operación permitida",
    handler: async ({ serverId, command }, { user, infrastructure, requestId }) =>
      infrastructure.runAdminCommand(user, serverId, command, requestId),
  }),

  defineCapability({
    name: "services.request_action",
    description: "Solicita iniciar, detener o reiniciar un servicio. La solicitud queda pendiente hasta que otro administrador la apruebe en el panel.",
    permission: "actions:request",
    inputSchema: { serverId: serverIdSchema, serviceName: serviceNameSchema, action: serviceActionSchema },
    errorMessage: "No se pudo crear la solicitud",
    handler: async ({ serverId, serviceName, action }, { user, infrastructure }) => {
      const pending = await infrastructure.requestServiceAction(user, serverId, serviceName, action, "action.requested.via-mcp");
      return { ...pending, message: "Pendiente de aprobación en el panel InfraOps." };
    },
  }),
  defineCapability({
    name: "actions.list",
    description: "Consulta las solicitudes de cambio que puedes revisar.",
    permission: null,
    inputSchema: {},
    errorMessage: "No se pudieron consultar las solicitudes",
    handler: async (_args, { user, infrastructure }) => infrastructure.listActions(user),
  }),

  defineCapability({
    name: "servers.system_info",
    description: "Consulta hostname, sistema operativo, kernel, arquitectura, uptime, carga, CPU y memoria de un servidor autorizado.",
    permission: "servers:diagnostics:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudo consultar la información del sistema",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.systemInfo(user, serverId),
  }),
  defineCapability({
    name: "servers.listening_ports",
    description: "Lista los puertos TCP en escucha de un servidor autorizado, con proceso y PID cuando están disponibles.",
    permission: "servers:diagnostics:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar los puertos en escucha",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.listeningPorts(user, serverId),
  }),
  defineCapability({
    name: "servers.find_port",
    description: "Indica qué proceso escucha en un puerto TCP de un servidor autorizado: proceso, PID, usuario, comando y directorio de trabajo cuando está disponible.",
    permission: "servers:diagnostics:read",
    inputSchema: { serverId: serverIdSchema, port: z.number().int().min(1).max(65535) },
    errorMessage: "No se pudo consultar el proceso del puerto",
    handler: async ({ serverId, port }, { user, infrastructure }) => infrastructure.findPort(user, serverId, port),
  }),
  defineCapability({
    name: "servers.list_processes",
    description: "Lista procesos de un servidor autorizado, ordenados por CPU o memoria, con límite (25 por defecto, máximo 100) y filtro opcional por nombre, comando o usuario.",
    permission: "servers:diagnostics:read",
    inputSchema: { serverId: serverIdSchema, ...diagnosticProcessSchema.shape },
    errorMessage: "No se pudieron consultar los procesos",
    handler: async ({ serverId, limit, sortBy, filter }, { user, infrastructure }) =>
      infrastructure.listProcesses(user, serverId, { limit, sortBy, filter }),
  }),
  defineCapability({
    name: "servers.disk_usage",
    description: "Sin path consulta el uso de los sistemas de archivos; con path devuelve el tamaño acotado de una carpeta dentro de las raíces permitidas del servidor (requiere servers:files:read).",
    permission: "servers:diagnostics:read",
    inputSchema: { serverId: serverIdSchema, path: pathInputSchema.optional() },
    errorMessage: "No se pudo consultar el uso de discos",
    handler: async ({ serverId, path }, { user, infrastructure }) => {
      if (path) return infrastructure.folderUsage(user, serverId, { path });
      return infrastructure.diskUsage(user, serverId);
    },
  }),
  defineCapability({
    name: "servers.tail_log",
    description: "Lee las últimas líneas de un log permitido (máximo 200, 50 por defecto). En Linux usa unit (servicio systemd) o path de la allowlist; en Windows usa logName (Application, System o Security). Admite filtros level y since para unit/logName.",
    permission: "servers:diagnostics:read",
    inputSchema: { serverId: serverIdSchema, ...diagnosticLogSchema.shape },
    errorMessage: "No se pudo leer el registro solicitado",
    handler: async ({ serverId, lines, unit, path, logName, level, since }, { user, infrastructure }) =>
      infrastructure.tailLog(user, serverId, { lines, unit, path, logName, level, since }),
  }),
  defineCapability({
    name: "servers.search_logs",
    description: "Busca un texto literal (sin distinguir mayúsculas) en un log permitido de un servidor autorizado. En Linux usa unit o path; en Windows usa logName. Devuelve hasta maxMatches coincidencias con número de línea.",
    permission: "servers:diagnostics:read",
    inputSchema: { serverId: serverIdSchema, ...searchLogsSchema.shape },
    errorMessage: "No se pudo buscar en los registros",
    handler: async ({ serverId, pattern, lines, maxMatches, unit, path, logName, level, since }, { user, infrastructure }) =>
      infrastructure.searchLogs(user, serverId, { pattern, lines, maxMatches, unit, path, logName, level, since }),
  }),
  defineCapability({
    name: "servers.log_sources",
    description: "Lista las fuentes de log permitidas del servidor: archivos de la allowlist, unidades systemd en ejecución o registros de eventos de Windows.",
    permission: "servers:diagnostics:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar las fuentes de log",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.logSources(user, serverId),
  }),
  defineCapability({
    name: "servers.list_system_users",
    description: "Lista usuarios y grupos del sistema operativo de un servidor autorizado (no las cuentas de InfraOps).",
    permission: "servers:diagnostics:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar los usuarios del sistema",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.listSystemUsers(user, serverId),
  }),
  defineCapability({
    name: "servers.network_info",
    description: "Consulta interfaces, rutas y servidores DNS de un servidor autorizado.",
    permission: "servers:diagnostics:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudo consultar la información de red",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.networkInfo(user, serverId),
  }),
  defineCapability({
    name: "servers.catalog_scripts",
    description: "Lista los scripts PowerShell aprobados, versionados y firmados por SHA-256 del catálogo, con sus parámetros validados, timeout y salida máxima.",
    permission: "servers:diagnostics:read",
    inputSchema: {},
    errorMessage: "No se pudieron consultar los scripts aprobados",
    handler: async (_args, { user, infrastructure }) => infrastructure.listApprovedPowerShellScripts(user),
  }),
  defineCapability({
    name: "servers.run_catalog_script",
    description: "Ejecuta un script PowerShell aprobado del catálogo (servicios, proxy o rendimiento) en un servidor Windows/WinRM con parámetros validados, salida acotada y timeout; no acepta scripts ni comandos arbitrarios.",
    permission: "servers:diagnostics:read",
    inputSchema: { serverId: serverIdSchema, ...approvedPowerShellRunFields },
    errorMessage: "No se pudo ejecutar el script aprobado",
    handler: async ({ serverId, scriptId, params }, { user, infrastructure }) => infrastructure.runApprovedPowerShellScript(user, serverId, { scriptId, ...(params !== undefined ? { params } : {}) }),
  }),
  defineCapability({
    name: "servers.network_probe",
    description: "Prueba conectividad acotada desde el servidor: ping (3 intentos), resolución DNS, conexión TCP a un puerto concreto o traceroute controlado (máximo 15 saltos y 20 líneas). Solo acepta IP o hostname validados, sin escaneo masivo.",
    permission: "servers:diagnostics:read",
    inputSchema: { serverId: serverIdSchema, ...networkProbeFields },
    errorMessage: "No se pudo completar el diagnóstico de red",
    handler: async ({ serverId, mode, target, port }, { user, infrastructure }) =>
      infrastructure.networkProbe(user, serverId, { mode, target, port }),
  }),
  defineCapability({
    name: "servers.windows_event_export",
    description: "Exporta de forma acotada hasta 100 eventos (50 por defecto) de un registro de Windows (Application, System o Security) con filtros opcionales de nivel y fecha, en formato jsonl o csv; limita el contenido a 128 KiB y marca truncated. En servidores no Windows devuelve supported=false.",
    permission: "servers:diagnostics:read",
    inputSchema: { serverId: serverIdSchema, ...windowsEventExportFields },
    errorMessage: "No se pudo exportar el registro de eventos",
    handler: async ({ serverId, ...input }, { user, infrastructure }) =>
      infrastructure.windowsEventExport(user, serverId, input),
  }),

  defineCapability({
    name: "servers.list_directory",
    description: "Lista archivos y carpetas de una ruta dentro de las raíces permitidas del servidor (máximo 200 entradas, 100 por defecto).",
    permission: "servers:files:read",
    inputSchema: { serverId: serverIdSchema, ...fileDirectorySchema.shape },
    errorMessage: "No se pudo listar el directorio",
    handler: async ({ serverId, path, limit }, { user, infrastructure }) =>
      infrastructure.listDirectory(user, serverId, { path, limit }),
  }),
  defineCapability({
    name: "servers.read_text",
    description: "Lee un archivo de texto UTF-8 pequeño (máximo 64 KiB, con truncado) dentro de las raíces permitidas. Rechaza archivos con nombres sensibles como .env o llaves privadas.",
    permission: "servers:files:read",
    inputSchema: { serverId: serverIdSchema, path: pathInputSchema },
    errorMessage: "No se pudo leer el archivo",
    handler: async ({ serverId, path }, { user, infrastructure }) =>
      infrastructure.readTextFile(user, serverId, { path }),
  }),
  defineCapability({
    name: "servers.search_files",
    description: "Busca archivos o carpetas por nombre dentro de una ruta permitida, de forma acotada y sin seguir enlaces simbólicos (máximo 200 resultados, 50 por defecto).",
    permission: "servers:files:read",
    inputSchema: { serverId: serverIdSchema, ...fileSearchSchema.shape },
    errorMessage: "No se pudieron buscar archivos",
    handler: async ({ serverId, path, pattern, limit }, { user, infrastructure }) =>
      infrastructure.searchFiles(user, serverId, { path, pattern, limit }),
  }),
  defineCapability({
    name: "servers.get_permissions",
    description: "Consulta propietario, grupo, modo y ACL de una ruta dentro de las raíces permitidas.",
    permission: "servers:files:read",
    inputSchema: { serverId: serverIdSchema, path: pathInputSchema },
    errorMessage: "No se pudieron consultar los permisos",
    handler: async ({ serverId, path }, { user, infrastructure }) =>
      infrastructure.getPermissions(user, serverId, { path }),
  }),
  defineCapability({
    name: "servers.list_shares",
    description: "Lista recursos compartidos (SMB en Windows; secciones de Samba en Linux) con sus permisos visibles.",
    permission: "servers:files:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron listar los recursos compartidos",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.listShares(user, serverId),
  }),
  defineCapability({
    name: "servers.create_folder",
    description: "Solicita crear una carpeta dentro de las raíces permitidas. Queda pendiente de aprobación por otra persona.",
    permission: "servers:files:write",
    inputSchema: { serverId: serverIdSchema, path: pathInputSchema },
    errorMessage: "No se pudo solicitar la creación de la carpeta",
    handler: async ({ serverId, path }, { user, infrastructure }) =>
      infrastructure.createFolder(user, serverId, { path }),
  }),
  defineCapability({
    name: "servers.write_text_file",
    description: "Solicita escribir un archivo de texto UTF-8 (máximo 32000 caracteres) dentro de las raíces permitidas del servidor. Queda pendiente de aprobación por otra persona.",
    permission: "servers:files:write",
    inputSchema: {
      serverId: serverIdSchema,
      path: pathInputSchema,
      content: textFileContentSchema,
      overwrite: z.boolean().optional(),
    },
    errorMessage: "No se pudo solicitar la escritura del archivo",
    handler: async ({ serverId, ...input }, { user, infrastructure }) =>
      infrastructure.writeTextFile(user, serverId, input),
  }),
  defineCapability({
    name: "servers.copy_path",
    description: "Solicita copiar un archivo o carpeta a otra ruta dentro de la misma raíz permitida. Queda pendiente de aprobación por otra persona.",
    permission: "servers:files:write",
    inputSchema: {
      serverId: serverIdSchema,
      path: pathInputSchema,
      destination: fileDestinationSchema,
      overwrite: z.boolean().optional(),
    },
    errorMessage: "No se pudo solicitar la copia de la ruta",
    handler: async ({ serverId, ...input }, { user, infrastructure }) =>
      infrastructure.copyPath(user, serverId, input),
  }),
  defineCapability({
    name: "servers.move_path",
    description: "Solicita mover un archivo o carpeta a otra ruta dentro de la misma raíz permitida. Queda pendiente de aprobación por otra persona.",
    permission: "servers:files:write",
    inputSchema: {
      serverId: serverIdSchema,
      path: pathInputSchema,
      destination: fileDestinationSchema,
      overwrite: z.boolean().optional(),
    },
    errorMessage: "No se pudo solicitar el movimiento de la ruta",
    handler: async ({ serverId, ...input }, { user, infrastructure }) =>
      infrastructure.movePath(user, serverId, input),
  }),
  defineCapability({
    name: "servers.delete_path",
    description: "Solicita eliminar un archivo o carpeta dentro de las raíces permitidas (recursive para carpetas no vacías). Queda pendiente de aprobación por otra persona.",
    permission: "servers:files:write",
    inputSchema: {
      serverId: serverIdSchema,
      path: pathInputSchema,
      recursive: z.boolean().optional(),
    },
    errorMessage: "No se pudo solicitar la eliminación de la ruta",
    handler: async ({ serverId, ...input }, { user, infrastructure }) =>
      infrastructure.deletePath(user, serverId, input),
  }),
  defineCapability({
    name: "servers.create_shared_folder",
    description: "Solicita crear una carpeta compartida con permisos (Linux: mode/owner/group; Windows: shareName/principal/access creando recurso SMB y ACL NTFS). Queda pendiente de aprobación.",
    permission: "servers:shares:manage",
    inputSchema: {
      serverId: serverIdSchema,
      path: pathInputSchema,
      shareName: shareNameSchema.optional(),
      owner: ownerSchema.optional(),
      group: groupSchema.optional(),
      mode: modeSchema.optional(),
      principal: principalSchema.optional(),
      access: accessSchema.optional(),
    },
    errorMessage: "No se pudo solicitar la carpeta compartida",
    handler: async ({ serverId, ...input }, { user, infrastructure }) =>
      infrastructure.createSharedFolder(user, serverId, input),
  }),
  defineCapability({
    name: "servers.set_permissions",
    description: "Solicita cambiar permisos de una ruta permitida (Linux: mode/owner/group; Windows: owner/acl con icacls). Requiere aprobación de otra persona.",
    permission: "servers:shares:manage",
    inputSchema: {
      serverId: serverIdSchema,
      path: pathInputSchema,
      mode: modeSchema.optional(),
      owner: ownerSchema.optional(),
      group: groupSchema.optional(),
      acl: z.array(aclEntrySchema).max(20).optional(),
      recursive: z.boolean().optional(),
    },
    errorMessage: "No se pudo solicitar el cambio de permisos",
    handler: async ({ serverId, ...input }, { user, infrastructure }) =>
      infrastructure.setPermissions(user, serverId, input),
  }),

  defineCapability({
    name: "servers.list_certificates",
    description: "Lista certificados TLS del servidor (rutas comunes en Linux; almacenes LocalMachine\\My y Root en Windows) con vencimiento y días restantes.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar los certificados",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.listCertificates(user, serverId),
  }),
  defineCapability({
    name: "servers.list_packages",
    description: "Lista paquetes instalados (dpkg/rpm en Linux; programas del registro en Windows), con filtro opcional por nombre y límite.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema, ...packageQuerySchema.shape },
    errorMessage: "No se pudieron consultar los paquetes",
    handler: async ({ serverId, filter, limit }, { user, infrastructure }) =>
      infrastructure.listPackages(user, serverId, { filter, limit }),
  }),
  defineCapability({
    name: "servers.pending_updates",
    description: "Consulta actualizaciones pendientes del sistema operativo (apt/dnf en Linux; Windows Update en Windows).",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar las actualizaciones pendientes",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.pendingUpdates(user, serverId),
  }),
  defineCapability({
    name: "servers.list_firewall_rules",
    description: "Lista reglas activas del firewall del servidor (ufw/firewalld/nft/iptables en Linux; Windows Firewall en Windows).",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema, limit: inventoryLimitSchema },
    errorMessage: "No se pudieron consultar las reglas de firewall",
    handler: async ({ serverId, limit }, { user, infrastructure }) =>
      infrastructure.listFirewallRules(user, serverId, { limit }),
  }),
  defineCapability({
    name: "servers.list_scheduled_tasks",
    description: "Lista tareas programadas (cron y systemd timers en Linux; Task Scheduler en Windows).",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema, limit: inventoryLimitSchema },
    errorMessage: "No se pudieron consultar las tareas programadas",
    handler: async ({ serverId, limit }, { user, infrastructure }) =>
      infrastructure.listScheduledTasks(user, serverId, { limit }),
  }),
  defineCapability({
    name: "servers.iis_inventory",
    description: "Lista sitios y pools de aplicaciones IIS en Windows con estado, ruta física, directorio de logs, bindings (con huella de certificado y sslFlags) y aplicaciones. En servidores sin IIS o no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudo consultar el inventario IIS",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.iisInventory(user, serverId),
  }),
  defineCapability({
    name: "servers.windows_details",
    description: "Consulta detalles ampliados de Windows: edición, versión, build, arquitectura, hardware, BIOS/UEFI, licenciamiento y discos físicos. En servidores no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar los detalles de Windows",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.windowsDetails(user, serverId),
  }),
  defineCapability({
    name: "servers.windows_features",
    description: "Lista roles y características de Windows con su estado (instalado, disponible, etc.) y origen de la consulta. En servidores no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar las características de Windows",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.windowsFeatures(user, serverId),
  }),
  defineCapability({
    name: "servers.windows_volumes",
    description: "Lista volúmenes lógicos de Windows con tamaño, espacio libre, uso, estado de salud y estado de BitLocker cuando está disponible. En servidores no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar los volúmenes de Windows",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.windowsVolumes(user, serverId),
  }),
  defineCapability({
    name: "servers.windows_hotfixes",
    description: "Lista los hotfixes instalados en Windows (KB, descripción, fecha e instalador cuando está disponible), ordenados del más reciente al más antiguo. En servidores no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar los hotfixes de Windows",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.windowsHotfixes(user, serverId),
  }),
  defineCapability({
    name: "servers.windows_firewall_policy",
    description: "Exporta la política de Windows Firewall: perfiles (Domain/Private/Public con acciones por defecto y logging) y hasta 500 reglas con dirección, acción, perfil y estado; indica truncated si hay más reglas. En servidores no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudo exportar la política de firewall de Windows",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.windowsFirewallPolicy(user, serverId),
  }),
  defineCapability({
    name: "servers.windows_vss",
    description: "Consulta VSS en Windows: copias de sombra recientes y almacenamiento de instantáneas (tamaño usado, asignado y máximo). En servidores no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudo consultar VSS en Windows",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.windowsVss(user, serverId),
  }),
  defineCapability({
    name: "servers.windows_sessions",
    description: "Lista sesiones de inicio de sesión locales activas en Windows (interactiva, RDP o en caché) con usuario, dominio, tipo, ID de logon y hora de inicio; máximo 100, más recientes primero. En servidores no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar las sesiones locales de Windows",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.windowsSessions(user, serverId),
  }),
  defineCapability({
    name: "servers.windows_network_profiles",
    description: "Lista los perfiles de conexión de red de Windows (nombre, alias e índice de interfaz, categoría de red Private/Public/Domain y conectividad IPv4/IPv6); máximo 50. En servidores no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar los perfiles de red de Windows",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.windowsNetworkProfiles(user, serverId),
  }),
  defineCapability({
    name: "servers.windows_local_users",
    description: "Lista usuarios y grupos locales de Windows: usuarios con SID, estado habilitado, descripción, último inicio y expiración de contraseña (máximo 200); grupos con SID, descripción y hasta 25 miembros (máximo 50 grupos). En servidores no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar los usuarios locales de Windows",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.windowsLocalUsers(user, serverId),
  }),
  defineCapability({
    name: "servers.windows_update_compliance",
    description: "Consulta cumplimiento de Windows Update: hasta 100 actualizaciones pendientes con KB, título, categorías, severidad, requisito de reinicio y tamaño; hasta 20 entradas recientes del historial; indica truncated, rebootRequired y última búsqueda. En servidores no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudo consultar el cumplimiento de Windows Update",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.windowsUpdateCompliance(user, serverId),
  }),
  defineCapability({
    name: "servers.windows_disks",
    description: "Lista discos físicos de Windows (máximo 50) con nombre, serie, tipo de medio/bus, tamaño, salud, estado operativo, uso, firmware y contadores SMART/reliability (temperatura, desgaste, horas encendido, errores de lectura/escritura) cuando están disponibles. En servidores no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar los discos físicos de Windows",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.windowsDisks(user, serverId),
  }),
  defineCapability({
    name: "servers.windows_disk_quotas",
    description: "Lista cuotas de disco NTFS de Windows (máximo 200) con volumen, usuario, espacio usado, límite, límite de aviso y estado; quotasAvailable=false si Windows no expone las cuotas. En servidores no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar las cuotas de disco de Windows",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.windowsDiskQuotas(user, serverId),
  }),
  defineCapability({
    name: "servers.reboot_verification",
    description: "Verifica si un servidor Windows reinició después de una fecha ISO dada comparando el último arranque (lastBootAt) con since; devuelve supported=false en conectores sin detalles Windows.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema, since: z.string().trim().min(1).max(64).optional() },
    errorMessage: "No se pudo verificar el reinicio del servidor",
    handler: async ({ serverId, since }, { user, infrastructure }) => infrastructure.verifyReboot(user, serverId, { ...(since ? { since } : {}) }),
  }),
  defineCapability({
    name: "servers.windows_certificates",
    description: "Lista certificados de Windows en LocalMachine\\My, Root y CA (máximo 200) con huella, sujeto, emisor, serie, vigencia, días restantes, clave privada y nombre descriptivo. En servidores no Windows devuelve supported=false.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudieron consultar los certificados de Windows",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.windowsCertificates(user, serverId),
  }),
  defineCapability({
    name: "servers.reboot_required",
    description: "Indica si el servidor requiere reinicio y los motivos detectados.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudo consultar si requiere reinicio",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.rebootRequired(user, serverId),
  }),
  defineCapability({
    name: "servers.time_sync",
    description: "Consulta el estado de sincronización horaria (NTP) y la zona horaria del servidor.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema },
    errorMessage: "No se pudo consultar la sincronización horaria",
    handler: async ({ serverId }, { user, infrastructure }) => infrastructure.timeSync(user, serverId),
  }),
  defineCapability({
    name: "servers.list_connections",
    description: "Lista conexiones TCP activas del servidor con dirección, puerto, estado y proceso cuando está disponible.",
    permission: "servers:inventory:read",
    inputSchema: { serverId: serverIdSchema, limit: inventoryLimitSchema },
    errorMessage: "No se pudieron consultar las conexiones",
    handler: async ({ serverId, limit }, { user, infrastructure }) =>
      infrastructure.listConnections(user, serverId, { limit }),
  }),

  defineCapability({
    name: "audit.search",
    description: "Consulta eventos de auditoría con filtros opcionales por tipo de evento, actor, objetivo y rango de fechas ISO 8601.",
    permission: "audit:read",
    inputSchema: { ...auditSearchSchema.shape },
    errorMessage: "No se pudo consultar la auditoría",
    handler: async (input, { user, infrastructure }) => infrastructure.searchAudit(user, input),
  }),
  defineCapability({
    name: "infra.overview",
    description: "Resumen consolidado según permisos: inventario de servidores, solicitudes visibles, conteos e inventario/solicitudes cloud si hay cloud:read.",
    permission: null,
    inputSchema: {},
    errorMessage: "No se pudo generar el resumen",
    handler: async (_args, { user, infrastructure, cloud }) => {
      const overview = await infrastructure.overview(user);
      if (!can(user, "cloud:read")) return overview;
      const instances = await cloud.list(user);
      const requests = await cloud.listRequests(user);
      return { ...overview, cloud: { instances, requests } };
    },
  }),

  defineCapability({
    name: "operations.catalog",
    description: "Lista el catálogo de operaciones controladas disponibles con riesgo, parámetros, advertencias, ejemplos, aprobaciones requeridas, timeout, rollback y si la cuenta puede solicitarlas.",
    permission: "servers:read",
    inputSchema: {},
    errorMessage: "No se pudo consultar el catálogo de operaciones",
    handler: async (_args, { user, infrastructure }) => infrastructure.listOperationCatalog(user),
  }),
  defineCapability({
    name: "runbooks.list",
    description: "Lista plantillas de runbook aprobadas y versionadas con sus pasos validados contra el catálogo de operaciones, advertencias e integridad SHA-256.",
    permission: "servers:read",
    inputSchema: {},
    errorMessage: "No se pudieron consultar las plantillas de runbook",
    handler: async (_args, { user, infrastructure }) => infrastructure.listRunbooks(user),
  }),
  defineCapability({
    name: "operations.catalog_integrity",
    description: "Devuelve el hash SHA-256 de integridad del catálogo de operaciones y si coincide con OPERATION_CATALOG_DIGEST configurado en el despliegue.",
    permission: "servers:read",
    inputSchema: {},
    errorMessage: "No se pudo consultar la integridad del catálogo de operaciones",
    handler: async (_args, { user, infrastructure }) => infrastructure.getOperationCatalogIntegrity(user),
  }),
  defineCapability({
    name: "operations.list",
    description: "Lista las solicitudes de operaciones controladas visibles para tu cuenta.",
    permission: "servers:read",
    inputSchema: {},
    errorMessage: "No se pudieron consultar las operaciones",
    handler: async (_args, { user, infrastructure }) => infrastructure.listOperations(user),
  }),
  defineCapability({
    name: "operations.preview",
    description: "Calcula una vista previa dry-run de una operación controlada: permisos, ventana, conflictos, estado actual y solicitado, impacto, advertencias y aprobaciones requeridas, sin crear la solicitud.",
    permission: "actions:request",
    inputSchema: operationPreviewFields,
    errorMessage: "No se pudo calcular la vista previa de la operación",
    handler: async (input, { user, infrastructure }) => infrastructure.previewOperation(user, input),
  }),
  defineCapability({
    name: "operations.request",
    description: "Solicita una operación controlada del catálogo (por ejemplo activar/desactivar una regla de firewall o tarea programada). Requiere justification y ticket no vacíos y queda pendiente de aprobación por otra persona.",
    permission: "actions:request",
    inputSchema: operationRequestFields,
    errorMessage: "No se pudo solicitar la operación controlada",
    handler: async (input, { user, infrastructure }) => infrastructure.requestOperation(user, input),
  }),
  defineCapability({
    name: "operations.cancel",
    description: "Cancela una solicitud de operación controlada pendiente o en cola propia (o visible para un aprobador). Las solicitudes ya en ejecución o finalizadas no se pueden cancelar.",
    permission: "servers:read",
    inputSchema: { id: operationRequestIdSchema },
    errorMessage: "No se pudo cancelar la operación controlada",
    handler: async ({ id }, { user, infrastructure }) => infrastructure.cancelOperation(user, id),
  }),
  defineCapability({
    name: "operations.retry",
    description: "Crea una nueva solicitud pendiente a partir de una operación fallida, conservando parámetros, justificación y ticket. Requiere nueva aprobación.",
    permission: "actions:request",
    inputSchema: { id: operationRequestIdSchema },
    errorMessage: "No se pudo reintentar la operación controlada",
    handler: async ({ id }, { user, infrastructure }) => infrastructure.retryOperation(user, id),
  }),
];

const capabilityIndex = new Map(capabilities.map((capability) => [capability.name, capability]));

export function getCapability(name: string): RegisteredCapability | null {
  return capabilityIndex.get(name) ?? null;
}
