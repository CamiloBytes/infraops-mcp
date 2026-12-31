import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const webServiceSchema = z.object({
  service: z.enum(["nginx", "apache2", "httpd", "haproxy", "caddy"], { message: "El servicio debe ser nginx, apache2, httpd, haproxy o caddy." }),
  action: z.enum(["reload", "restart"], { message: "La acción debe ser reload o restart." }),
}).strict();

const siteNameSchema = z.string()
  .trim()
  .min(1, "Indica el nombre del sitio.")
  .max(81, "El nombre del sitio es demasiado largo.")
  .regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$/, "Usa un nombre de sitio sin rutas ni caracteres especiales.")
  .refine((value) => !value.includes(".."), "El nombre del sitio no es válido.");

const webPrepareSchema = z.object({
  service: z.enum(["nginx", "apache2", "httpd", "haproxy", "caddy"], { message: "El servicio debe ser nginx, apache2, httpd, haproxy o caddy." }),
  port: z.number().int("El puerto debe ser un entero.").min(1, "El puerto debe estar entre 1 y 65535.").max(65535, "El puerto debe estar entre 1 y 65535."),
}).strict();

const webSiteSchema = z.object({
  webServer: z.enum(["nginx", "apache2", "httpd"], { message: "El servidor de sitios debe ser nginx, apache2 o httpd." }),
  siteName: siteNameSchema,
  enabled: z.boolean(),
}).strict();

function webServiceStatus(state: { installed: boolean; active: boolean; configTestOk: boolean | null }): string {
  if (!state.installed) return "not_installed";
  if (!state.active) return "inactive";
  if (state.configTestOk === false) return "invalid_config";
  if (state.configTestOk === null) return "unknown";
  return "ready";
}

export const linuxWebOperations = [
  defineOperation({
    id: "linux.web.service.prepare",
    version: 1,
    title: "Preparar servicio web Linux en un puerto",
    description: "Configura automáticamente Apache, HAProxy o Caddy en el puerto indicado (nginx solo admite 80 en esta operación), valida la configuración y reinicia el servicio mediante el helper root controlado. Requiere aprobación crítica.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 180_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: webPrepareSchema,
    summarize: (params: { service: string; port: number }) => `Preparar ${params.service} escuchando en el puerto ${params.port}`,
    connectorCapability: "linux.web",
    examples: [{ service: "apache2", port: 8080 }],
    warnings: [
      "Configura el puerto del servicio web y reinicia el proceso; puede interrumpir conexiones activas.",
      "Apache deshabilita el sitio 000-default para evitar conflictos de puerto.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxWebServiceState(server, credentials, params.service as "nginx" | "apache2" | "httpd" | "haproxy" | "caddy");
      return {
        value: !state.installed ? "not_installed" : state.active && state.configTestOk === true ? "ready" : "not_ready",
        target: `web_service_config:${state.service}:${params.port}`,
        snapshot: { installed: state.installed, active: state.active, configTestOk: state.configTestOk, configTestMessage: state.configTestMessage, version: state.version },
      };
    },
    requestedValue: () => "ready",
    validateState(state, { params }) {
      const service = String(params.service);
      if (state.value === "not_installed") failPrecondition(`El servicio web ${service} no está instalado; instala primero el paquete con linux.package.install`);
      if (service === "nginx" && Number(params.port) !== 80) {
        failPrecondition("nginx se prepara en el puerto 80; para otros puertos usa linux.web.site.create con un vhost específico");
      }
    },
    async apply({ connector, server, credentials, params }) {
      await connector.prepareLinuxWebService(server, credentials, params.service as "nginx" | "apache2" | "httpd" | "haproxy" | "caddy", Number(params.port));
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { configTestOk?: boolean | null; version?: string | null } | undefined;
      return {
        ...(snapshot?.configTestOk !== undefined ? { configTestOk: snapshot.configTestOk } : {}),
        ...(snapshot?.version ? { version: snapshot.version } : {}),
      };
    },
  }),
  defineOperation({
    id: "linux.web.service.reload",
    version: 1,
    title: "Validar y recargar servicio web Linux",
    description: "Valida la configuración del servicio web o proxy (nginx, Apache, HAProxy o Caddy), recarga o reinicia el servicio mediante systemd, verifica el estado y la validez de la configuración posterior. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 60_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: webServiceSchema,
    summarize: (params: { service: string; action: string }) => `${params.action === "restart" ? "Reiniciar" : "Recargar"} ${params.service} tras validar su configuración`,
    connectorCapability: "linux.web",
    examples: [{ service: "nginx", action: "reload" }],
    warnings: [
      "La recarga o reinicio puede cortar conexiones activas brevemente; la configuración se valida antes de aplicar.",
      "Si la verificación posterior falla, el rollback intenta reiniciar el servicio con la configuración actual.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxWebServiceState(server, credentials, params.service as "nginx" | "apache2" | "httpd" | "haproxy" | "caddy");
      return {
        value: webServiceStatus(state),
        target: `web_service:${state.service}`,
        snapshot: {
          installed: state.installed,
          active: state.active,
          configTestOk: state.configTestOk,
          configTestMessage: state.configTestMessage,
          version: state.version,
        },
      };
    },
    requestedValue: () => "ready",
    validateState(state, { params }) {
      const service = String(params.service);
      const snapshot = state.snapshot as { configTestMessage?: string | null } | undefined;
      if (state.value === "not_installed") failPrecondition(`El servicio web ${service} no está instalado`);
      if (state.value === "inactive") failPrecondition(`El servicio web ${service} no está activo`);
      if (state.value === "invalid_config") {
        failPrecondition(`La configuración de ${service} no es válida: ${snapshot?.configTestMessage ?? "sin detalle"}`);
      }
      if (state.value === "unknown") failPrecondition(`No se pudo validar la configuración de ${service}`);
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const service = params.service as "nginx" | "apache2" | "httpd" | "haproxy" | "caddy";
      const action = options.revert ? "restart" : params.action === "restart" ? "restart" : "reload";
      await connector.applyLinuxWebServiceAction(server, credentials, service, action);
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { configTestOk?: boolean | null } | undefined;
      const service = state.target.startsWith("web_service:") ? state.target.slice("web_service:".length) : undefined;
      return {
        ...(service ? { webService: service } : {}),
        ...(snapshot?.configTestOk !== undefined ? { configTestOk: snapshot.configTestOk } : {}),
      };
    },
  }),
  defineOperation({
    id: "linux.web.site.set_enabled",
    version: 1,
    title: "Habilitar o deshabilitar sitio web Linux",
    description: "Habilita o deshabilita un sitio existente en sites-available de nginx o Apache, valida la configuración con la herramienta del servidor, recarga el servicio y revierte el cambio si falla. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 60_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: webSiteSchema,
    summarize: (params: { webServer: string; siteName: string; enabled: boolean }) => `${params.enabled ? "Habilitar" : "Deshabilitar"} sitio ${params.siteName} en ${params.webServer}`,
    connectorCapability: "linux.web",
    examples: [{ webServer: "nginx", siteName: "default", enabled: false }],
    warnings: [
      "El sitio debe existir en sites-available; la operación no crea ni modifica configuraciones de vhost ni certificados.",
      "Si la configuración resultante no valida, el cambio de enlace se revierte automáticamente.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxWebSiteState(
        server,
        credentials,
        params.webServer as "nginx" | "apache2" | "httpd",
        String(params.siteName),
      );
      return {
        value: state.enabled ? "enabled" : "disabled",
        target: `web_site:${state.webServer}:${state.siteName}`,
        snapshot: {
          available: state.available,
          enabled: state.enabled,
          serviceInstalled: state.service.installed,
          serviceActive: state.service.active,
          configTestOk: state.service.configTestOk,
          configTestMessage: state.service.configTestMessage,
        },
      };
    },
    requestedValue: (params) => (params.enabled === true ? "enabled" : "disabled"),
    validateState(state, { params }) {
      const snapshot = state.snapshot as {
        available?: boolean;
        serviceInstalled?: boolean;
        serviceActive?: boolean;
      } | undefined;
      const webServer = String(params.webServer);
      if (snapshot?.available !== true) failPrecondition("El sitio no existe en sites-available");
      if (snapshot?.serviceInstalled !== true) failPrecondition(`El servicio web ${webServer} no está instalado`);
      if (snapshot?.serviceActive !== true) failPrecondition(`El servicio web ${webServer} no está activo`);
      if (state.value === (params.enabled === true ? "enabled" : "disabled")) {
        failPrecondition(params.enabled === true ? "El sitio ya está habilitado" : "El sitio ya está deshabilitado");
      }
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxWebSiteEnabled(
        server,
        credentials,
        params.webServer as "nginx" | "apache2" | "httpd",
        String(params.siteName),
        value === "enabled",
      );
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { configTestOk?: boolean | null } | undefined;
      return {
        ...(snapshot?.configTestOk !== undefined ? { configTestOk: snapshot.configTestOk } : {}),
      };
    },
  }),
];
