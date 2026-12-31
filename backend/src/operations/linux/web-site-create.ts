import { z } from "zod";
import { resolveAllowedRemotePath } from "../../services/remote-paths.js";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const webServerSchema = z.enum(["nginx", "apache2", "httpd"], { message: "El servidor de sitios debe ser nginx, apache2 o httpd." });

const siteNameSchema = z.string()
  .trim()
  .min(1, "Indica el nombre del sitio.")
  .max(81, "El nombre del sitio es demasiado largo.")
  .regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$/, "Usa un nombre de sitio sin rutas ni caracteres especiales.")
  .refine((value) => !value.includes(".."), "El nombre del sitio no es válido.");

const siteCreateSchema = z.object({
  webServer: webServerSchema,
  siteName: siteNameSchema,
  port: z.number().int("El puerto debe ser un entero.").min(1, "El puerto debe estar entre 1 y 65535.").max(65535, "El puerto debe estar entre 1 y 65535."),
  serverName: z.string().trim().min(1, "Indica el serverName.").max(253, "El serverName es demasiado largo.")
    .regex(/^[A-Za-z0-9*_.-]+$/, "Usa un dominio, IP o _ sin rutas ni caracteres especiales."),
  documentRoot: z.string().trim().min(1, "Indica la carpeta raíz del sitio.").max(512, "La ruta es demasiado larga.")
    .regex(/^\/[A-Za-z0-9._/-]*$/, "Usa una ruta absoluta de Linux sin caracteres especiales.")
    .refine((value) => !value.split("/").some((segment) => segment === "." || segment === ".."), "La ruta no puede contener . ni .."),
}).strict();

const siteDeleteSchema = z.object({
  webServer: webServerSchema,
  siteName: siteNameSchema,
}).strict();

function siteFile(webServer: string, siteName: string): string {
  if (webServer === "nginx") return `/etc/nginx/sites-available/${siteName}`;
  return webServer === "httpd" ? `/etc/httpd/conf.d-available/${siteName}.conf` : `/etc/apache2/sites-available/${siteName}.conf`;
}

export const linuxWebSiteOperations = [
  defineOperation({
    id: "linux.web.site.create",
    version: 1,
    title: "Crear y habilitar sitio web Linux",
    description: "Crea un vhost con plantilla controlada para nginx o Apache en sites-available, lo habilita en sites-enabled, valida la configuración, recarga el servicio y revierte eliminando el sitio si falla. Requiere aprobación de otra persona.",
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
    schema: siteCreateSchema,
    summarize: (params: { webServer: string; siteName: string; port: number; serverName: string }) => `Crear sitio ${params.siteName} en ${params.webServer} (puerto ${params.port}, server_name ${params.serverName})`,
    connectorCapability: "linux.web",
    examples: [{ webServer: "nginx", siteName: "infraops-site", port: 80, serverName: "_", documentRoot: "/var/www/infraops-site" }],
    warnings: [
      "La carpeta raíz debe estar dentro de fileRoots; publica el contenido después con servers.create_web_page.",
      "La plantilla no configura TLS/certificados; añádelos como ampliación posterior.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxWebSiteState(server, credentials, params.webServer as "nginx" | "apache2" | "httpd", String(params.siteName));
      return {
        value: state.available ? "present" : "absent",
        target: `web_site_config:${state.webServer}:${state.siteName}`,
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
    requestedValue: () => "present",
    validateState(state, { params, server }) {
      const snapshot = state.snapshot as { serviceInstalled?: boolean; serviceActive?: boolean } | undefined;
      const webServer = String(params.webServer);
      if (state.value === "present") failPrecondition("El sitio ya existe en sites-available");
      if (snapshot?.serviceInstalled !== true) failPrecondition(`El servicio web ${webServer} no está instalado`);
      if (snapshot?.serviceActive !== true) failPrecondition(`El servicio web ${webServer} no está activo`);
      try {
        resolveAllowedRemotePath(server, String(params.documentRoot), false);
      } catch (error) {
        failPrecondition(`La carpeta del sitio no está permitida: ${error instanceof Error ? error.message : "fuera de fileRoots"}`);
      }
    },
    async apply({ connector, server, credentials, params }, value) {
      const webServer = params.webServer as "nginx" | "apache2" | "httpd";
      const siteName = String(params.siteName);
      if (value !== "present") {
        await connector.removeLinuxWebSite(server, credentials, webServer, siteName);
        return;
      }
      await connector.createLinuxWebSite(server, credentials, {
        webServer,
        siteName,
        port: Number(params.port),
        serverName: String(params.serverName),
        documentRoot: String(params.documentRoot),
      });
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { enabled?: boolean; configTestOk?: boolean | null } | undefined;
      const parts = state.target.split(":");
      return {
        webServer: parts[1] ?? null,
        siteName: parts.slice(2).join(":") || null,
        siteFile: parts[1] && parts[2] ? siteFile(parts[1], parts.slice(2).join(":")) : null,
        ...(snapshot?.enabled !== undefined ? { enabled: snapshot.enabled } : {}),
        ...(snapshot?.configTestOk !== undefined ? { configTestOk: snapshot.configTestOk } : {}),
      };
    },
  }),
  defineOperation({
    id: "linux.web.site.delete",
    version: 1,
    title: "Eliminar sitio web Linux",
    description: "Elimina un vhost existente (archivo en sites-available y enlace en sites-enabled) de nginx o Apache usando el helper root, valida la configuración y recarga el servicio. La eliminación no tiene rollback automático. Requiere aprobación crítica.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 60_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: siteDeleteSchema,
    summarize: (params: { webServer: string; siteName: string }) => `Eliminar sitio ${params.siteName} de ${params.webServer}`,
    connectorCapability: "linux.web",
    examples: [{ webServer: "nginx", siteName: "infraops-site" }],
    warnings: [
      "La eliminación del archivo de vhost no tiene rollback automático; verifica que el sitio no sea necesario antes de aprobar.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxWebSiteState(server, credentials, params.webServer as "nginx" | "apache2" | "httpd", String(params.siteName));
      return {
        value: state.available ? "present" : "absent",
        target: `web_site_config:${state.webServer}:${state.siteName}`,
        snapshot: { available: state.available, enabled: state.enabled, serviceInstalled: state.service.installed, serviceActive: state.service.active },
      };
    },
    requestedValue: () => "absent",
    validateState(state, { params }) {
      const snapshot = state.snapshot as { serviceInstalled?: boolean } | undefined;
      if (state.value !== "present") failPrecondition("El sitio no existe en sites-available");
      if (snapshot?.serviceInstalled !== true) failPrecondition(`El servicio web ${String(params.webServer)} no está instalado`);
    },
    async apply({ connector, server, credentials, params }, value, options) {
      if (options.revert) return;
      if (value === "present") return;
      await connector.removeLinuxWebSite(server, credentials, params.webServer as "nginx" | "apache2" | "httpd", String(params.siteName));
    },
    resultExtras(state) {
      const parts = state.target.split(":");
      return {
        webServer: parts[1] ?? null,
        siteName: parts.slice(2).join(":") || null,
      };
    },
  }),
];
