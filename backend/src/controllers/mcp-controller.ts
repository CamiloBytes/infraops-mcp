import type { NextFunction, Request, Response, Router } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";
import type { AuthenticationService } from "../services/index.js";
import { AccessError, ConnectorError, MissingEntityError, ValidationError, can, type InfrastructureService } from "../services/index.js";
import { requireMcpAuthentication, requireUser } from "../middleware/index.js";
import type { CloudService } from "../services/index.js";
import { adminCommandIds } from "../interfaces/index.js";

function textResult(value: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }] };
}

function toolError(error: unknown, fallback: string) {
  const displayable = error instanceof AccessError || error instanceof ConnectorError
    || error instanceof MissingEntityError || error instanceof ValidationError;
  return { ...textResult({ error: displayable ? error.message : fallback }), isError: true };
}

export function registerMcpController(
  router: Router,
  authentication: AuthenticationService,
  infrastructure: InfrastructureService,
  cloud: CloudService,
): void {
  const authenticate = requireMcpAuthentication(authentication);
  router.all("/mcp", authenticate, async (request: Request, response: Response, next: NextFunction) => {
    const user = requireUser(request);
    const server = new McpServer({ name: "infraops-mcp", version: "0.1.0" });

    server.registerTool("cloud.instances", {
      description: "Lista instancias AWS y Azure importadas dentro de tu alcance. Sus ID se usan en acciones cloud.", inputSchema: {},
    }, async () => {
      try { return textResult(await cloud.list(user)); }
      catch (error) { return toolError(error, "No se pudo consultar el inventario cloud"); }
    });
    server.registerTool("cloud.refresh", {
      description: "Actualiza el estado de una instancia AWS o Azure autorizada.", inputSchema: { instanceId: z.uuid() },
    }, async ({ instanceId }) => {
      try { return textResult(await cloud.refresh(user, instanceId)); }
      catch (error) { return toolError(error, "No se pudo actualizar la instancia"); }
    });
    server.registerTool("cloud.request_action", {
      description: "Solicita encender, apagar o reiniciar una instancia. stop en Azure detiene y desasigna. Otra persona debe aprobar en el panel.",
      inputSchema: { instanceId: z.uuid(), action: z.enum(["start", "stop", "restart"]) },
    }, async ({ instanceId, action }) => {
      try { return textResult(await cloud.request(user, instanceId, action)); }
      catch (error) { return toolError(error, "No se pudo solicitar la operación cloud"); }
    });
    server.registerTool("cloud.actions", {
      description: "Consulta el estado de las solicitudes cloud visibles para tu cuenta.", inputSchema: {},
    }, async () => {
      try { return textResult(await cloud.listRequests(user)); }
      catch (error) { return toolError(error, "No se pudieron consultar las solicitudes cloud"); }
    });

    server.registerTool("servers.list", {
      description: "Lista los servidores a los que tu usuario tiene acceso.",
      inputSchema: {},
    }, async () => {
      try { return textResult(await infrastructure.listServers(user)); }
      catch (error) { return toolError(error, "No se pudieron listar los servidores"); }
    });

    server.registerTool("servers.health", {
      description: "Consulta estado, uso de CPU, memoria, disco y tiempo activo de un servidor autorizado.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.serverHealth(user, serverId)); }
      catch (error) { return toolError(error, "No se pudo consultar el servidor"); }
    });

    server.registerTool("services.list", {
      description: "Lista los servicios del servidor autorizado.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.listServices(user, serverId)); }
      catch (error) { return toolError(error, "No se pudieron consultar los servicios"); }
    });

    server.registerTool("servers.list_files", {
      description: "Lista archivos regulares directamente publicados en /var/www/infraops-demo. No incluye enlaces simbólicos ni archivos ocultos.",
      inputSchema: { serverId: z.uuid() },
    }, async ({ serverId }, extra) => {
      try { return textResult(await infrastructure.listServerFiles(user, serverId, String(extra.requestId))); }
      catch (error) { return toolError(error, "No se pudieron listar los archivos publicados"); }
    });

    server.registerTool("servers.download_file", {
      description: "Descarga como Base64 un archivo regular dentro de /var/www/infraops-demo, con un máximo de 1 MiB.",
      inputSchema: { serverId: z.uuid(), fileName: z.string().min(1).max(128) },
    }, async ({ serverId, fileName }, extra) => {
      try {
        const file = await infrastructure.downloadServerFile(user, serverId, fileName, String(extra.requestId));
        return textResult({ fileName: file.fileName, size: file.size, encoding: "base64", content: file.content.toString("base64") });
      } catch (error) { return toolError(error, "No se pudo descargar el archivo"); }
    });

    server.registerTool("servers.write_file", {
      description: "Escribe UTF-8 de forma atómica únicamente en index.html dentro de /var/www/infraops-demo. Máximo 1 MiB.",
      inputSchema: { serverId: z.uuid(), fileName: z.literal("index.html"), content: z.string().max(1024 * 1024) },
    }, async ({ serverId, fileName, content }, extra) => {
      try { return textResult(await infrastructure.writeServerFile(user, serverId, fileName, content, String(extra.requestId))); }
      catch (error) { return toolError(error, "No se pudo escribir el archivo"); }
    });

    server.registerTool("servers.deploy", {
      description: "Valida y publica un documento HTML revisado en index.html dentro de /var/www/infraops-demo; no ejecuta comandos en el servidor. nginx servirá el HTML al navegador. Máximo 1 MiB.",
      inputSchema: { serverId: z.uuid(), html: z.string().max(1024 * 1024) },
    }, async ({ serverId, html }, extra) => {
      try { return textResult(await infrastructure.deployServerFile(user, serverId, html, String(extra.requestId))); }
      catch (error) { return toolError(error, "No se pudo publicar el documento"); }
    });

    server.registerTool("servers.run_command", {
      description: "Ejecuta una operación enumerada de administración nginx/sistema. Solo Root/Admin con servers:exec; no admite comandos ni argumentos libres.",
      inputSchema: { serverId: z.uuid(), command: z.enum(adminCommandIds) },
    }, async ({ serverId, command }, extra) => {
      try { return textResult(await infrastructure.runAdminCommand(user, serverId, command, String(extra.requestId))); }
      catch (error) { return toolError(error, "No se pudo ejecutar la operación permitida"); }
    });

    server.registerTool("services.request_action", {
      description: "Solicita iniciar, detener o reiniciar un servicio. La solicitud queda pendiente hasta que otro administrador la apruebe en el panel.",
      inputSchema: { serverId: z.string().uuid(), serviceName: z.string().min(1).max(128), action: z.enum(["start", "stop", "restart"]) },
    }, async ({ serverId, serviceName, action }) => {
      try {
        const pending = await infrastructure.requestServiceAction(user, serverId, serviceName, action, "action.requested.via-mcp");
        return textResult({ ...pending, message: "Pendiente de aprobación en el panel InfraOps." });
      } catch (error) {
        return toolError(error, "No se pudo crear la solicitud");
      }
    });

    server.registerTool("actions.list", {
      description: "Consulta las solicitudes de cambio que puedes revisar.",
      inputSchema: {},
    }, async () => {
      try { return textResult(await infrastructure.listActions(user)); }
      catch (error) { return toolError(error, "No se pudieron consultar las solicitudes"); }
    });

    server.registerTool("servers.system_info", {
      description: "Consulta hostname, sistema operativo, kernel, arquitectura, uptime, carga, CPU y memoria de un servidor autorizado.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.systemInfo(user, serverId)); }
      catch (error) { return toolError(error, "No se pudo consultar la información del sistema"); }
    });

    server.registerTool("servers.listening_ports", {
      description: "Lista los puertos TCP en escucha de un servidor autorizado, con proceso y PID cuando están disponibles.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.listeningPorts(user, serverId)); }
      catch (error) { return toolError(error, "No se pudieron consultar los puertos en escucha"); }
    });

    server.registerTool("servers.find_port", {
      description: "Indica qué proceso escucha en un puerto TCP de un servidor autorizado: proceso, PID, usuario, comando y directorio de trabajo cuando está disponible.",
      inputSchema: { serverId: z.string().uuid(), port: z.number().int().min(1).max(65535) },
    }, async ({ serverId, port }) => {
      try { return textResult(await infrastructure.findPort(user, serverId, port)); }
      catch (error) { return toolError(error, "No se pudo consultar el proceso del puerto"); }
    });

    server.registerTool("servers.list_processes", {
      description: "Lista procesos de un servidor autorizado, ordenados por CPU o memoria, con límite (25 por defecto, máximo 100) y filtro opcional por nombre, comando o usuario.",
      inputSchema: {
        serverId: z.string().uuid(),
        limit: z.number().int().min(1).max(100).optional(),
        sortBy: z.enum(["cpu", "memory"]).optional(),
        filter: z.string().max(100).optional(),
      },
    }, async ({ serverId, limit, sortBy, filter }) => {
      try { return textResult(await infrastructure.listProcesses(user, serverId, { limit, sortBy, filter })); }
      catch (error) { return toolError(error, "No se pudieron consultar los procesos"); }
    });

    server.registerTool("servers.disk_usage", {
      description: "Sin path consulta el uso de los sistemas de archivos; con path devuelve el tamaño acotado de una carpeta dentro de las raíces permitidas del servidor (requiere servers:files:read).",
      inputSchema: { serverId: z.string().uuid(), path: z.string().min(1).max(4096).optional() },
    }, async ({ serverId, path }) => {
      try {
        if (path) return textResult(await infrastructure.folderUsage(user, serverId, { path }));
        return textResult(await infrastructure.diskUsage(user, serverId));
      } catch (error) { return toolError(error, "No se pudo consultar el uso de discos"); }
    });

    server.registerTool("servers.tail_log", {
      description: "Lee las últimas líneas de un log permitido (máximo 200, 50 por defecto). En Linux usa unit (servicio systemd) o path de la allowlist; en Windows usa logName (Application, System o Security). Admite filtros level y since para unit/logName.",
      inputSchema: {
        serverId: z.string().uuid(),
        lines: z.number().int().min(1).max(200).optional(),
        unit: z.string().min(1).max(128).optional(),
        path: z.string().min(1).max(256).optional(),
        logName: z.string().min(1).max(100).optional(),
        level: z.enum(["debug", "info", "warning", "error", "critical"]).optional(),
        since: z.string().min(10).max(40).optional(),
      },
    }, async ({ serverId, lines, unit, path, logName, level, since }) => {
      try { return textResult(await infrastructure.tailLog(user, serverId, { lines, unit, path, logName, level, since })); }
      catch (error) { return toolError(error, "No se pudo leer el registro solicitado"); }
    });

    server.registerTool("servers.search_logs", {
      description: "Busca un texto literal (sin distinguir mayúsculas) en un log permitido de un servidor autorizado. En Linux usa unit o path; en Windows usa logName. Devuelve hasta maxMatches coincidencias con número de línea.",
      inputSchema: {
        serverId: z.string().uuid(),
        pattern: z.string().min(1).max(100),
        lines: z.number().int().min(1).max(2000).optional(),
        maxMatches: z.number().int().min(1).max(100).optional(),
        unit: z.string().min(1).max(128).optional(),
        path: z.string().min(1).max(256).optional(),
        logName: z.string().min(1).max(100).optional(),
        level: z.enum(["debug", "info", "warning", "error", "critical"]).optional(),
        since: z.string().min(10).max(40).optional(),
      },
    }, async ({ serverId, pattern, lines, maxMatches, unit, path, logName, level, since }) => {
      try { return textResult(await infrastructure.searchLogs(user, serverId, { pattern, lines, maxMatches, unit, path, logName, level, since })); }
      catch (error) { return toolError(error, "No se pudo buscar en los registros"); }
    });

    server.registerTool("servers.log_sources", {
      description: "Lista las fuentes de log permitidas del servidor: archivos de la allowlist, unidades systemd en ejecución o registros de eventos de Windows.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.logSources(user, serverId)); }
      catch (error) { return toolError(error, "No se pudieron consultar las fuentes de log"); }
    });

    server.registerTool("servers.list_system_users", {
      description: "Lista usuarios y grupos del sistema operativo de un servidor autorizado (no las cuentas de InfraOps).",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.listSystemUsers(user, serverId)); }
      catch (error) { return toolError(error, "No se pudieron consultar los usuarios del sistema"); }
    });

    server.registerTool("servers.network_info", {
      description: "Consulta interfaces, rutas y servidores DNS de un servidor autorizado.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.networkInfo(user, serverId)); }
      catch (error) { return toolError(error, "No se pudo consultar la información de red"); }
    });

    server.registerTool("servers.network_probe", {
      description: "Prueba conectividad acotada desde el servidor: ping (3 intentos), resolución DNS o conexión TCP a un puerto concreto. Solo acepta IP o hostname validados, sin escaneo masivo.",
      inputSchema: {
        serverId: z.string().uuid(),
        mode: z.enum(["ping", "dns", "tcp"]),
        target: z.string().trim().min(1).max(253),
        port: z.number().int().min(1).max(65535).optional(),
      },
    }, async ({ serverId, mode, target, port }) => {
      try { return textResult(await infrastructure.networkProbe(user, serverId, { mode, target, port })); }
      catch (error) { return toolError(error, "No se pudo completar el diagnóstico de red"); }
    });

    server.registerTool("servers.list_directory", {
      description: "Lista archivos y carpetas de una ruta dentro de las raíces permitidas del servidor (máximo 200 entradas, 100 por defecto).",
      inputSchema: { serverId: z.string().uuid(), path: z.string().min(1).max(4096), limit: z.number().int().min(1).max(200).optional() },
    }, async ({ serverId, path, limit }) => {
      try { return textResult(await infrastructure.listDirectory(user, serverId, { path, limit })); }
      catch (error) { return toolError(error, "No se pudo listar el directorio"); }
    });

    server.registerTool("servers.read_text", {
      description: "Lee un archivo de texto UTF-8 pequeño (máximo 64 KiB, con truncado) dentro de las raíces permitidas. Rechaza archivos con nombres sensibles como .env o llaves privadas.",
      inputSchema: { serverId: z.string().uuid(), path: z.string().min(1).max(4096) },
    }, async ({ serverId, path }) => {
      try { return textResult(await infrastructure.readTextFile(user, serverId, { path })); }
      catch (error) { return toolError(error, "No se pudo leer el archivo"); }
    });

    server.registerTool("servers.search_files", {
      description: "Busca archivos o carpetas por nombre dentro de una ruta permitida, de forma acotada y sin seguir enlaces simbólicos (máximo 200 resultados, 50 por defecto).",
      inputSchema: {
        serverId: z.string().uuid(),
        path: z.string().min(1).max(4096),
        pattern: z.string().min(1).max(100),
        limit: z.number().int().min(1).max(200).optional(),
      },
    }, async ({ serverId, path, pattern, limit }) => {
      try { return textResult(await infrastructure.searchFiles(user, serverId, { path, pattern, limit })); }
      catch (error) { return toolError(error, "No se pudieron buscar archivos"); }
    });

    server.registerTool("servers.get_permissions", {
      description: "Consulta propietario, grupo, modo y ACL de una ruta dentro de las raíces permitidas.",
      inputSchema: { serverId: z.string().uuid(), path: z.string().min(1).max(4096) },
    }, async ({ serverId, path }) => {
      try { return textResult(await infrastructure.getPermissions(user, serverId, { path })); }
      catch (error) { return toolError(error, "No se pudieron consultar los permisos"); }
    });

    server.registerTool("servers.list_shares", {
      description: "Lista recursos compartidos (SMB en Windows; secciones de Samba en Linux) con sus permisos visibles.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.listShares(user, serverId)); }
      catch (error) { return toolError(error, "No se pudieron listar los recursos compartidos"); }
    });

    server.registerTool("servers.create_folder", {
      description: "Solicita crear una carpeta dentro de las raíces permitidas. Queda pendiente de aprobación por otra persona.",
      inputSchema: { serverId: z.string().uuid(), path: z.string().min(1).max(4096) },
    }, async ({ serverId, path }) => {
      try { return textResult(await infrastructure.createFolder(user, serverId, { path })); }
      catch (error) { return toolError(error, "No se pudo solicitar la creación de la carpeta"); }
    });

    server.registerTool("servers.create_shared_folder", {
      description: "Solicita crear una carpeta compartida con permisos (Linux: mode/owner/group; Windows: shareName/principal/access creando recurso SMB y ACL NTFS). Queda pendiente de aprobación.",
      inputSchema: {
        serverId: z.string().uuid(),
        path: z.string().min(1).max(4096),
        shareName: z.string().min(1).max(80).optional(),
        owner: z.string().min(1).max(128).optional(),
        group: z.string().min(1).max(64).optional(),
        mode: z.string().regex(/^[0-7]{3,4}$/).optional(),
        principal: z.string().min(1).max(128).optional(),
        access: z.enum(["read", "modify", "full"]).optional(),
      },
    }, async ({ serverId, path, shareName, owner, group, mode, principal, access }) => {
      try { return textResult(await infrastructure.createSharedFolder(user, serverId, { path, shareName, owner, group, mode, principal, access })); }
      catch (error) { return toolError(error, "No se pudo solicitar la carpeta compartida"); }
    });

    server.registerTool("servers.set_permissions", {
      description: "Solicita cambiar permisos de una ruta permitida (Linux: mode/owner/group; Windows: owner/acl con icacls). Requiere aprobación de otra persona.",
      inputSchema: {
        serverId: z.string().uuid(),
        path: z.string().min(1).max(4096),
        mode: z.string().regex(/^[0-7]{3,4}$/).optional(),
        owner: z.string().min(1).max(128).optional(),
        group: z.string().min(1).max(64).optional(),
        acl: z.array(z.object({
          principal: z.string().min(1).max(128),
          rights: z.enum(["read", "modify", "full"]),
          access: z.enum(["allow", "deny"]),
        })).max(20).optional(),
        recursive: z.boolean().optional(),
      },
    }, async ({ serverId, path, mode, owner, group, acl, recursive }) => {
      try { return textResult(await infrastructure.setPermissions(user, serverId, { path, mode, owner, group, acl, recursive })); }
      catch (error) { return toolError(error, "No se pudo solicitar el cambio de permisos"); }
    });

    server.registerTool("servers.list_certificates", {
      description: "Lista certificados TLS del servidor (rutas comunes en Linux; almacenes LocalMachine\\My y Root en Windows) con vencimiento y días restantes.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.listCertificates(user, serverId)); }
      catch (error) { return toolError(error, "No se pudieron consultar los certificados"); }
    });

    server.registerTool("servers.list_packages", {
      description: "Lista paquetes instalados (dpkg/rpm en Linux; programas del registro en Windows), con filtro opcional por nombre y límite.",
      inputSchema: {
        serverId: z.string().uuid(),
        filter: z.string().max(100).optional(),
        limit: z.number().int().min(1).max(200).optional(),
      },
    }, async ({ serverId, filter, limit }) => {
      try { return textResult(await infrastructure.listPackages(user, serverId, { filter, limit })); }
      catch (error) { return toolError(error, "No se pudieron consultar los paquetes"); }
    });

    server.registerTool("servers.pending_updates", {
      description: "Consulta actualizaciones pendientes del sistema operativo (apt/dnf en Linux; Windows Update en Windows).",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.pendingUpdates(user, serverId)); }
      catch (error) { return toolError(error, "No se pudieron consultar las actualizaciones pendientes"); }
    });

    server.registerTool("servers.list_firewall_rules", {
      description: "Lista reglas activas del firewall del servidor (ufw/firewalld/nft/iptables en Linux; Windows Firewall en Windows).",
      inputSchema: { serverId: z.string().uuid(), limit: z.number().int().min(1).max(200).optional() },
    }, async ({ serverId, limit }) => {
      try { return textResult(await infrastructure.listFirewallRules(user, serverId, { limit })); }
      catch (error) { return toolError(error, "No se pudieron consultar las reglas de firewall"); }
    });

    server.registerTool("servers.list_scheduled_tasks", {
      description: "Lista tareas programadas (cron y systemd timers en Linux; Task Scheduler en Windows).",
      inputSchema: { serverId: z.string().uuid(), limit: z.number().int().min(1).max(200).optional() },
    }, async ({ serverId, limit }) => {
      try { return textResult(await infrastructure.listScheduledTasks(user, serverId, { limit })); }
      catch (error) { return toolError(error, "No se pudieron consultar las tareas programadas"); }
    });

    server.registerTool("servers.iis_inventory", {
      description: "Lista sitios y pools de aplicaciones IIS en Windows con estado, ruta física y bindings. En servidores sin IIS o no Windows devuelve supported=false.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.iisInventory(user, serverId)); }
      catch (error) { return toolError(error, "No se pudo consultar el inventario IIS"); }
    });

    server.registerTool("servers.windows_details", {
      description: "Consulta detalles ampliados de Windows: edición, versión, build, arquitectura, hardware, BIOS/UEFI, licenciamiento y discos físicos. En servidores no Windows devuelve supported=false.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.windowsDetails(user, serverId)); }
      catch (error) { return toolError(error, "No se pudieron consultar los detalles de Windows"); }
    });

    server.registerTool("servers.reboot_required", {
      description: "Indica si el servidor requiere reinicio y los motivos detectados.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.rebootRequired(user, serverId)); }
      catch (error) { return toolError(error, "No se pudo consultar si requiere reinicio"); }
    });

    server.registerTool("servers.time_sync", {
      description: "Consulta el estado de sincronización horaria (NTP) y la zona horaria del servidor.",
      inputSchema: { serverId: z.string().uuid() },
    }, async ({ serverId }) => {
      try { return textResult(await infrastructure.timeSync(user, serverId)); }
      catch (error) { return toolError(error, "No se pudo consultar la sincronización horaria"); }
    });

    server.registerTool("servers.list_connections", {
      description: "Lista conexiones TCP activas del servidor con dirección, puerto, estado y proceso cuando está disponible.",
      inputSchema: { serverId: z.string().uuid(), limit: z.number().int().min(1).max(200).optional() },
    }, async ({ serverId, limit }) => {
      try { return textResult(await infrastructure.listConnections(user, serverId, { limit })); }
      catch (error) { return toolError(error, "No se pudieron consultar las conexiones"); }
    });

    server.registerTool("audit.search", {
      description: "Consulta eventos de auditoría con filtros opcionales por tipo de evento, actor, objetivo y rango de fechas ISO 8601.",
      inputSchema: {
        eventType: z.string().min(1).max(120).optional(),
        actor: z.string().min(1).max(200).optional(),
        targetType: z.string().min(1).max(100).optional(),
        targetId: z.string().min(1).max(200).optional(),
        from: z.string().min(10).max(40).optional(),
        to: z.string().min(10).max(40).optional(),
        limit: z.number().int().min(1).max(200).optional(),
      },
    }, async ({ eventType, actor, targetType, targetId, from, to, limit }) => {
      try { return textResult(await infrastructure.searchAudit(user, { eventType, actor, targetType, targetId, from, to, limit })); }
      catch (error) { return toolError(error, "No se pudo consultar la auditoría"); }
    });

    server.registerTool("infra.overview", {
      description: "Resumen consolidado según permisos: inventario de servidores, solicitudes visibles, conteos e inventario/solicitudes cloud si hay cloud:read.",
      inputSchema: {},
    }, async () => {
      try {
        const overview = await infrastructure.overview(user);
        if (!can(user, "cloud:read")) return textResult(overview);
        const instances = await cloud.list(user);
        const requests = await cloud.listRequests(user);
        return textResult({ ...overview, cloud: { instances, requests } });
      } catch (error) { return toolError(error, "No se pudo generar el resumen"); }
    });

    server.registerTool("operations.catalog", {
      description: "Lista el catálogo de operaciones controladas disponibles, su riesgo, si requieren aprobación y si la cuenta puede solicitarlas.",
      inputSchema: {},
    }, async () => {
      try { return textResult(await infrastructure.listOperationCatalog(user)); }
      catch (error) { return toolError(error, "No se pudo consultar el catálogo de operaciones"); }
    });

    server.registerTool("operations.list", {
      description: "Lista las solicitudes de operaciones controladas visibles para tu cuenta.",
      inputSchema: {},
    }, async () => {
      try { return textResult(await infrastructure.listOperations(user)); }
      catch (error) { return toolError(error, "No se pudieron consultar las operaciones"); }
    });

    server.registerTool("operations.request", {
      description: "Solicita una operación controlada del catálogo (por ejemplo activar/desactivar una regla de firewall o tarea programada). Queda pendiente de aprobación por otra persona.",
      inputSchema: {
        operationId: z.string().min(1).max(120),
        serverId: z.string().uuid(),
        params: z.record(z.string(), z.unknown()),
        justification: z.string().trim().min(1).max(500),
        ticket: z.string().trim().min(1).max(100).regex(/^[A-Za-z0-9_.\/-]+$/),
        breakGlass: z.boolean().optional(),
      },
    }, async ({ operationId, serverId, params, justification, ticket, breakGlass }) => {
      try { return textResult(await infrastructure.requestOperation(user, { operationId, serverId, params, justification, ticket, breakGlass })); }
      catch (error) { return toolError(error, "No se pudo solicitar la operación controlada"); }
    });

    server.registerTool("operations.cancel", {
      description: "Cancela una solicitud de operación controlada pendiente o en cola propia (o visible para un aprobador). Las solicitudes ya en ejecución o finalizadas no se pueden cancelar.",
      inputSchema: { id: z.string().uuid() },
    }, async ({ id }) => {
      try { return textResult(await infrastructure.cancelOperation(user, id)); }
      catch (error) { return toolError(error, "No se pudo cancelar la operación controlada"); }
    });

    server.registerTool("operations.retry", {
      description: "Crea una nueva solicitud pendiente a partir de una operación fallida, conservando parámetros, justificación y ticket. Requiere nueva aprobación.",
      inputSchema: { id: z.string().uuid() },
    }, async ({ id }) => {
      try { return textResult(await infrastructure.retryOperation(user, id)); }
      catch (error) { return toolError(error, "No se pudo reintentar la operación controlada"); }
    });

    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    response.on("close", () => { transport.close().catch(() => undefined); });
    try {
      await server.connect(transport);
      await transport.handleRequest(request, response, request.body);
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });
}
