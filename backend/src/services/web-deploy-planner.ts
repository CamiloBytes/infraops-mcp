import type { LinuxWebInventory, LinuxWebServiceName } from "../interfaces/server-connector.js";
import { isAllowedLinuxPackage } from "../operations/linux/packages.js";

export type WebDeployEngine = "nginx" | "apache2" | "caddy" | "haproxy";
export type WebDeployPlanInput = {
  webServer: "auto" | WebDeployEngine;
  port: number;
  serverName: string;
  siteName: string;
  documentRoot: string;
};

export type WebDeployStepStatus = "ready" | "needed" | "optional" | "blocked" | "manual";

export interface WebDeployStep {
  order: number;
  id: string;
  title: string;
  status: WebDeployStepStatus;
  tool: string | null;
  operationId?: string;
  params?: Record<string, unknown>;
  requiredApprovals?: number;
  reason: string;
  filePath?: string;
  configSnippet?: string;
}

export interface WebDeployPlan {
  serverId: string;
  serverName: string;
  os: string;
  engine: WebDeployEngine;
  engineReason: string;
  goal: WebDeployPlanInput;
  allowlist: { packageName: string; allowed: boolean };
  steps: WebDeployStep[];
  warnings: string[];
}

export interface BuildWebDeployPlanInput {
  serverId: string;
  serverName: string;
  os: string;
  inventory: LinuxWebInventory;
  params: WebDeployPlanInput;
  documentRootAllowed: boolean;
  documentRootReason?: string;
}

const PACKAGE_BY_ENGINE: Record<WebDeployEngine, string> = {
  nginx: "nginx",
  apache2: "apache2",
  caddy: "caddy",
  haproxy: "haproxy",
};

const SITE_PATH_BY_ENGINE: Record<WebDeployEngine, (siteName: string) => string> = {
  nginx: (siteName) => `/etc/nginx/sites-available/${siteName}`,
  apache2: (siteName) => `/etc/apache2/sites-available/${siteName}.conf`,
  caddy: () => "/etc/caddy/Caddyfile",
  haproxy: () => "/etc/haproxy/haproxy.cfg",
};

const SITE_OPERATION_SUPPORTED: Record<WebDeployEngine, boolean> = {
  nginx: true,
  apache2: true,
  caddy: false,
  haproxy: false,
};

function pickEngine(inventory: LinuxWebInventory, requested: WebDeployPlanInput["webServer"]): { engine: WebDeployEngine; reason: string } {
  const services = new Map(inventory.services.map((service) => [service.service, service]));
  const order: WebDeployEngine[] = ["nginx", "apache2", "caddy", "haproxy"];
  if (requested !== "auto") return { engine: requested, reason: "Servidor solicitado explícitamente." };
  const active = order.find((engine) => services.get(engine)?.installed && services.get(engine)?.active);
  if (active) return { engine: active, reason: `${active} ya está instalado y activo en el servidor.` };
  const installed = order.find((engine) => services.get(engine)?.installed);
  if (installed) return { engine: installed, reason: `${installed} ya está instalado en el servidor (aunque no está activo).` };
  return { engine: "nginx", reason: "No hay servidor web instalado; se recomienda nginx para publicar un sitio estático." };
}

function configSnippetFor(engine: WebDeployEngine, params: WebDeployPlanInput): string {
  if (engine === "nginx") {
    return [
      "server {",
      `    listen ${params.port};`,
      `    listen [::]:${params.port};`,
      `    server_name ${params.serverName};`,
      `    root ${params.documentRoot};`,
      "    index index.html;",
      "    location / {",
      "        try_files $uri $uri/ =404;",
      "    }",
      "}",
      "",
    ].join("\n");
  }
  if (engine === "apache2") {
    return [
      `<VirtualHost *:${params.port}>`,
      `    ServerName ${params.serverName}`,
      `    DocumentRoot ${params.documentRoot}`,
      `    <Directory ${params.documentRoot}>`,
      "        Require all granted",
      "    </Directory>",
      "</VirtualHost>",
      "",
    ].join("\n");
  }
  if (engine === "caddy") {
    return [
      `${params.serverName}:${params.port} {`,
      `    root * ${params.documentRoot}`,
      "    file_server",
      "}",
      "",
    ].join("\n");
  }
  return [
    "frontend web_front",
    `    bind *:${params.port}`,
    "    mode http",
    "    # Para servir archivos estáticos con HAProxy se necesita un backend HTTP;",
    "    # HAProxy no sirve archivos estáticos por sí solo.",
    "    # Considera nginx/Apache/Caddy para contenido estático.",
    "",
  ].join("\n");
}

export function buildWebDeployPlan(input: BuildWebDeployPlanInput): WebDeployPlan {
  const { inventory, params } = input;
  const { engine, reason } = pickEngine(inventory, params.webServer);
  const service: LinuxWebServiceName = engine;
  const state = inventory.services.find((item) => item.service === service);
  const installed = state?.installed === true;
  const active = state?.active === true;
  const configTestOk = state?.configTestOk;
  const packageName = PACKAGE_BY_ENGINE[engine];
  const packageAllowed = isAllowedLinuxPackage(packageName);
  const steps: WebDeployStep[] = [];
  let order = 0;
  const addStep = (step: Omit<WebDeployStep, "order">) => {
    steps.push({ order: ++order, ...step });
  };

  if (!installed) {
    addStep({
      id: "install_engine",
      title: `Instalar ${packageName}`,
      status: packageAllowed ? "needed" : "blocked",
      tool: "operations.request",
      operationId: "linux.package.install",
      params: { packageName },
      requiredApprovals: 1,
      reason: packageAllowed
        ? `El servidor web ${engine} no está instalado; instala ${packageName} desde los repositorios configurados.`
        : `El paquete ${packageName} no está en la allowlist; agrégalo a LINUX_PACKAGE_ALLOWLIST en infraops.env y reinicia InfraOps.`,
    });
  }

  if (!active) {
    addStep({
      id: "start_engine",
      title: `Iniciar ${engine}`,
      status: "needed",
      tool: "operations.request",
      operationId: "linux.systemd.unit.set_active",
      params: { unitName: `${service}.service`, action: "start" },
      requiredApprovals: 1,
      reason: installed
        ? `El servicio ${service} está inactivo; inícialo con systemd.`
        : `Tras instalar ${packageName}, verifica que ${service} quede activo; si no, inícialo con systemd.`,
    });
  }

  if (installed && configTestOk === false) {
    addStep({
      id: "fix_config",
      title: `Corregir configuración de ${engine}`,
      status: "blocked",
      tool: null,
      reason: `La configuración actual de ${engine} no es válida: ${state?.configTestMessage ?? "sin detalle"}. Corrígela antes de continuar.`,
    });
  }

  if (engine === "apache2") {
    addStep({
      id: "prepare_engine",
      title: `Preparar Apache en el puerto ${params.port}`,
      status: "needed",
      tool: "operations.request",
      operationId: "linux.web.service.prepare",
      params: { service: "apache2", port: params.port },
      requiredApprovals: 2,
      reason: `Configura Apache para escuchar en ${params.port}, deshabilita el sitio por defecto y reinicia el servicio de forma controlada.`,
    });
  }

  addStep({
    id: "publish_content",
    title: "Publicar contenido en la carpeta del sitio",
    status: input.documentRootAllowed ? "ready" : "blocked",
    tool: "servers.create_web_page",
    params: {
      serverId: input.serverId,
      directory: params.documentRoot,
      fileName: "index.html",
      html: "<!doctype html><html><head><meta charset=\"utf-8\"><title>InfraOps</title></head><body><h1>Sitio publicado</h1></body></html>",
      overwrite: true,
    },
    reason: input.documentRootAllowed
      ? `Publica el HTML en ${params.documentRoot} (dentro de las raíces permitidas); crea la carpeta si falta. Reemplaza el HTML por el contenido real.`
      : `${input.documentRootReason ?? `La carpeta ${params.documentRoot} no está dentro de las raíces permitidas (fileRoots) del servidor.`} Agrega la raíz en Configuración → Carpetas permitidas o elige otra carpeta.`,
  });

  const existingSite = inventory.sites.find((site) => site.webServer === engine && site.siteName === params.siteName);
  if (SITE_OPERATION_SUPPORTED[engine]) {
    if (existingSite?.available) {
      addStep({
        id: "enable_site",
        title: `${existingSite.enabled ? "Verificar" : "Habilitar"} sitio ${params.siteName} en ${engine}`,
        status: existingSite.enabled ? "optional" : "needed",
        tool: "operations.request",
        operationId: "linux.web.site.set_enabled",
        params: { webServer: engine, siteName: params.siteName, enabled: true },
        requiredApprovals: 1,
        reason: existingSite.enabled
          ? `El sitio ${params.siteName} ya está habilitado en ${engine}.`
          : `El sitio ${params.siteName} existe en sites-available y está deshabilitado; habilítalo con validación y recarga controlada.`,
      });
    } else {
      const filePath = SITE_PATH_BY_ENGINE[engine](params.siteName);
      addStep({
        id: "create_site",
        title: `Crear y habilitar sitio ${params.siteName} en ${engine}`,
        status: "needed",
        tool: "operations.request",
        operationId: "linux.web.site.create",
        params: {
          webServer: engine,
          siteName: params.siteName,
          port: params.port,
          serverName: params.serverName,
          documentRoot: params.documentRoot,
        },
        requiredApprovals: 1,
        filePath,
        configSnippet: configSnippetFor(engine, params),
        reason: `El sitio ${params.siteName} no existe; se crea ${filePath} con plantilla ${engine}, se habilita, se valida la configuración y se recarga con rollback automático si falla.`,
      });
    }
  } else {
    addStep({
      id: "configure_site",
      title: `Configurar ${engine} para el sitio ${params.siteName}`,
      status: "manual",
      tool: null,
      filePath: SITE_PATH_BY_ENGINE[engine](params.siteName),
      configSnippet: configSnippetFor(engine, params),
      reason: `${engine} no usa sitios en sites-available; agrega la configuración indicada en ${SITE_PATH_BY_ENGINE[engine](params.siteName)} y luego recarga el servicio. Ten en cuenta que HAProxy no sirve archivos estáticos por sí solo; para contenido estático es preferible nginx, Apache o Caddy.`,
    });
  }

  addStep({
    id: "reload_engine",
    title: `Validar y recargar ${engine}`,
    status: installed && configTestOk === true ? "ready" : "needed",
    tool: "operations.request",
    operationId: "linux.web.service.reload",
    params: { service: engine, action: "reload" },
    requiredApprovals: 1,
    reason: `Valida la configuración de ${engine} antes de recargar y verifica que el servicio siga activo y con configuración válida.`,
  });

  if (params.port !== 22 && params.port !== 3000) {
    addStep({
      id: "open_firewall",
      title: `Revisar firewall para el puerto ${params.port}/tcp`,
      status: "optional",
      tool: "operations.request",
      operationId: "linux.firewall.port.allow",
      params: { port: params.port, protocol: "tcp" },
      requiredApprovals: 1,
      reason: `Si el firewall del servidor está activo, permite ${params.port}/tcp para que el sitio sea accesible desde la red. La operación exige que el firewall esté activo.`,
    });
  }

  addStep({
    id: "verify_service",
    title: "Verificar que el puerto responde localmente",
    status: "ready",
    tool: "servers.network_probe",
    params: { serverId: input.serverId, mode: "tcp", target: "127.0.0.1", port: params.port },
    reason: `Comprueba con un sondeo TCP local que ${engine} escucha en el puerto ${params.port}; después valida el acceso HTTP desde tu red o DNS.`,
  });

  return {
    serverId: input.serverId,
    serverName: input.serverName,
    os: input.os,
    engine,
    engineReason: reason,
    goal: {
      ...params,
      documentRoot: params.documentRoot,
    },
    allowlist: { packageName, allowed: packageAllowed },
    steps,
    warnings: [
      "Las operaciones de cambio se ejecutan solo después de que otra persona las apruebe en el panel (Aprobaciones).",
      "La creación automática de vhosts con plantilla está disponible para nginx y Apache; Caddy/HAProxy siguen requiriendo configuración manual guiada por la plantilla.",
      "Antes de exponer el sitio verifica DNS, certificados TLS y reglas de firewall.",
    ],
  };
}
