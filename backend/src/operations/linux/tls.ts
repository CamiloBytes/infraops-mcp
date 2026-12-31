import { createHash } from "node:crypto";
import { z } from "zod";
import { resolveAllowedRemotePath } from "../../services/remote-paths.js";
import type { LinuxWebConnector } from "../../interfaces/server-connector.js";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const tlsCertSchema = z.object({
  name: z.string().trim().regex(/^[a-z0-9][a-z0-9_-]{0,47}$/, "El nombre TLS debe usar minúsculas, números, guion o guion bajo."),
  certificate: z.string().min(1).max(20000).refine((value) => value.includes("-----BEGIN CERTIFICATE-----") && value.includes("-----END CERTIFICATE-----"), "El certificado debe estar en formato PEM."),
  privateKey: z.string().min(1).max(20000).refine((value) => /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(value) && value.includes("-----END"), "La clave privada debe estar en formato PEM.")
    .meta({ writeOnly: true, format: "password" }),
}).strict();

type TlsParams = { name: string; certificate: string; privateKey: string };

const tlsVhostSchema = z.object({
  webServer: z.enum(["nginx", "apache2", "httpd"], { message: "El servidor de sitios debe ser nginx, apache2 o httpd." }),
  siteName: z.string().trim().min(1, "Indica el nombre del sitio.").max(81, "El nombre del sitio es demasiado largo.")
    .regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$/, "Usa un nombre de sitio sin rutas ni caracteres especiales.")
    .refine((value) => !value.includes(".."), "El nombre del sitio no es válido."),
  certificateName: z.string().trim().regex(/^[a-z0-9][a-z0-9_-]{0,47}$/, "El nombre del certificado TLS no es válido."),
  serverName: z.string().trim().min(1, "Indica el serverName.").max(253, "El serverName es demasiado largo.")
    .regex(/^[A-Za-z0-9*_.-]+$/, "Usa un dominio, IP o _ sin rutas ni caracteres especiales."),
  port: z.number().int("El puerto debe ser un entero.").min(1, "El puerto debe estar entre 1 y 65535.").max(65535, "El puerto debe estar entre 1 y 65535.").default(443),
  documentRoot: z.string().trim().min(1, "Indica la carpeta raíz del sitio.").max(512, "La ruta es demasiado larga.")
    .regex(/^\/[A-Za-z0-9._/-]*$/, "Usa una ruta absoluta de Linux sin caracteres especiales.")
    .refine((value) => !value.split("/").some((segment) => segment === "." || segment === ".."), "La ruta no puede contener . ni .."),
}).strict();

type TlsVhostParams = { webServer: "nginx" | "apache2" | "httpd"; siteName: string; certificateName: string; serverName: string; port: number; documentRoot: string };

export const linuxTlsOperations = [
  defineOperation({
    id: "linux.tls.certificate.set",
    version: 1,
    title: "Desplegar certificado y clave TLS gestionados",
    description: "Sube certificado y clave privada por SFTP a temporales 0600, valida PEM/coincidencia de clave con openssl mediante el helper root, instala /etc/ssl/infraops/<nombre>.crt (0644) y .key (0600) con backup y rollback. La clave privada se cifra en reposo y nunca queda en el plan ni en la auditoría.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: true,
    schema: tlsCertSchema,
    summarize: (params: TlsParams) => `Desplegar certificado TLS gestionado ${params.name}`,
    connectorCapability: "linux.tls",
    secretParams: ["privateKey"],
    examples: [{ name: "web_demo", certificate: "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----", privateKey: "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----" }],
    warnings: [
      "La clave privada se transmite por SFTP y se cifra en reposo; no se muestra en planes, resultados ni auditoría.",
      "El certificado y la clave deben coincidir y estar vigentes; el despliegue no modifica automáticamente los vhosts.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxTlsCertificateState(server, credentials, String(params.name));
      const expected = createHash("sha256").update(String(params.certificate), "utf8").digest("hex");
      return {
        value: state.present && state.sha256 ? state.sha256 : "absent",
        target: `tls_cert:${params.name}`,
        snapshot: { available: state.available, present: state.present, expectedSha256: expected, previousSha256: state.sha256 },
      };
    },
    requestedValue: (params) => createHash("sha256").update(String(params.certificate), "utf8").digest("hex"),
    validateState(state) {
      const snapshot = state.snapshot as { available?: boolean; expectedSha256?: string } | undefined;
      if (snapshot?.available !== true) failPrecondition("openssl/helper TLS no están disponibles en el servidor");
      if (state.value === snapshot.expectedSha256) failPrecondition("El certificado TLS ya está desplegado con ese contenido");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) {
        await connector.restoreLinuxTlsCertificate(server, credentials, String(params.name));
        return;
      }
      await connector.deployLinuxTlsCertificate(server, credentials, String(params.name), String(params.certificate), String(params.privateKey));
    },
    resultExtras(state) {
      return { tlsCertificateState: state.value === "absent" ? "absent" : "present", tlsCertificatePath: `/etc/ssl/infraops/${state.target.replace(/^tls_cert:/, "")}.crt` };
    },
  }),
  defineOperation({
    id: "linux.tls.vhost.set",
    version: 1,
    title: "Crear vhost TLS gestionado en web Linux",
    description: "Crea un vhost habilitado para nginx, Apache (apache2/httpd) con TLS en el puerto indicado usando un certificado gestionado en /etc/ssl/infraops/<nombre>.crt y su clave .key; valida la configuración del servidor, recarga y elimina el vhost en rollback. No permite sobrescribir un sitio existente. Requiere aprobación de otra persona.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_reversible", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: true,
    schema: tlsVhostSchema,
    summarize: (params: TlsVhostParams) => `Crear vhost TLS ${params.siteName} en ${params.webServer} puerto ${params.port} con certificado ${params.certificateName}`,
    connectorCapability: "linux.tls",
    examples: [{ webServer: "nginx", siteName: "infraops-tls", certificateName: "web_demo", serverName: "_", port: 443, documentRoot: "/var/www/html" }],
    warnings: [
      "El certificado y la clave deben haberse desplegado antes con linux.tls.certificate.set; el vhost referencia esas rutas gestionadas.",
      "La carpeta raíz debe estar dentro de fileRoots; para Apache2 puede requerir el módulo SSL y para httpd el paquete mod_ssl.",
      "No se modifica automáticamente el certificado ni su renovación.",
    ],
    async readState({ connector, server, credentials, params }) {
      const webConnector = connector as unknown as LinuxWebConnector;
      const site = await webConnector.getLinuxWebSiteState(server, credentials, params.webServer as TlsVhostParams["webServer"], String(params.siteName));
      const cert = await connector.getLinuxTlsCertificateState(server, credentials, String(params.certificateName));
      return {
        value: site.available ? "present" : "absent",
        target: `web_tls_site:${site.webServer}:${site.siteName}`,
        snapshot: {
          siteName: site.siteName, webServer: site.webServer, certificateName: String(params.certificateName),
          available: site.available, enabled: site.enabled,
          serviceInstalled: site.service.installed, serviceActive: site.service.active,
          configTestOk: site.service.configTestOk, configTestMessage: site.service.configTestMessage,
          certificateAvailable: cert.available, certificatePresent: cert.present,
        },
      };
    },
    requestedValue: () => "present",
    validateState(state, { params, server }) {
      const snapshot = state.snapshot as { serviceInstalled?: boolean; serviceActive?: boolean; certificateAvailable?: boolean; certificatePresent?: boolean } | undefined;
      if (state.value === "present") failPrecondition("El sitio ya existe en el servidor");
      if (snapshot?.serviceInstalled !== true) failPrecondition(`El servicio web ${String(params.webServer)} no está instalado`);
      if (snapshot?.serviceActive !== true) failPrecondition(`El servicio web ${String(params.webServer)} no está activo`);
      if (snapshot?.certificateAvailable !== true || snapshot?.certificatePresent !== true) failPrecondition("El certificado TLS gestionado no está desplegado en el servidor");
      try {
        resolveAllowedRemotePath(server, String(params.documentRoot), false);
      } catch (error) {
        failPrecondition(`La carpeta del sitio no está permitida: ${error instanceof Error ? error.message : "fuera de fileRoots"}`);
      }
    },
    async apply({ connector, server, credentials, params }, value) {
      const webConnector = connector as unknown as LinuxWebConnector;
      const webServer = params.webServer as TlsVhostParams["webServer"];
      const siteName = String(params.siteName);
      if (value !== "present") {
        await webConnector.removeLinuxWebSite(server, credentials, webServer, siteName);
        return;
      }
      await webConnector.createLinuxWebSite(server, credentials, {
        webServer,
        siteName,
        port: Number(params.port),
        serverName: String(params.serverName),
        documentRoot: String(params.documentRoot),
        tlsCertificateName: String(params.certificateName),
      });
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { certificateName?: string; configTestOk?: boolean | null; webServer?: string; siteName?: string } | undefined;
      const parts = state.target.split(":");
      return {
        webServer: parts[1] ?? snapshot?.webServer ?? null,
        siteName: parts.slice(2).join(":") || snapshot?.siteName || null,
        certificateName: snapshot?.certificateName ?? null,
        ...(snapshot?.configTestOk !== undefined ? { configTestOk: snapshot.configTestOk } : {}),
      };
    },
  }),
];
