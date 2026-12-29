import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { workspaceRoot } from "./load-env.js";
import { loadRuntimeConfig } from "./runtime/index.js";

const runtimeConfig = loadRuntimeConfig();
function integerEnv(name: string, fallback: number, min: number, max: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const parsed = Number(raw);
  return Number.isInteger(parsed) && parsed >= min && parsed <= max ? parsed : fallback;
}
const publicUrl = process.env.PUBLIC_URL?.trim() || runtimeConfig.publicUrl || "http://localhost:5173";
// Instalación guiada por el asistente: crea un administrador local con contraseña.
// En ese caso se permite login local (y no se exige OIDC) aunque NODE_ENV sea production.
const wizardLocalAdmin = Boolean(runtimeConfig.admin);

export const config = {
  env: process.env.NODE_ENV ?? "development",
  installed: runtimeConfig.installed,
  port: Number(process.env.PORT ?? 3000),
  bindHost: process.env.BIND_HOST ?? (process.env.NODE_ENV === "production" ? "0.0.0.0" : "127.0.0.1"),
  get databaseUrl(): string {
    return process.env.DATABASE_URL?.trim() || runtimeConfig.database.url || "";
  },
  sessionSecret: runtimeConfig.secrets.sessionSecret,
  credentialKey: runtimeConfig.secrets.credentialKey,
  publicUrl,
  isHttps: new URL(publicUrl).protocol === "https:",
  localAuthEnabled: process.env.LOCAL_AUTH_ENABLED === "true" || wizardLocalAdmin,
  localTestPassword: process.env.LOCAL_TEST_PASSWORD ?? "",
  oidcIssuerUrl: process.env.OIDC_ISSUER_URL ?? "",
  oidcClientId: process.env.OIDC_CLIENT_ID ?? "",
  oidcClientSecret: process.env.OIDC_CLIENT_SECRET ?? "",
  oidcRootGroup: process.env.OIDC_ROOT_GROUP ?? "infraops-root",
  oidcAdminGroup: process.env.OIDC_ADMIN_GROUP ?? "infraops-admin",
  oidcOperatorGroup: process.env.OIDC_OPERATOR_GROUP ?? "infraops-operator",
  bootstrapAdminEmails: (process.env.BOOTSTRAP_ADMIN_EMAILS ?? "")
    .split(",")
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean),
  powershellBin: process.env.POWERSHELL_BIN?.trim() || (process.platform === "win32" ? "powershell.exe" : "pwsh"),
  operationTimeoutMs: process.env.OPERATION_TIMEOUT_MS?.trim()
    ? Math.max(1, Number(process.env.OPERATION_TIMEOUT_MS) || 30_000)
    : Number.MAX_SAFE_INTEGER,
  operationCatalogDigest: process.env.OPERATION_CATALOG_DIGEST?.trim() || "",
  operationCriticalApprovals: integerEnv("CRITICAL_OPERATION_APPROVALS", 2, 1, 5),
  linuxPackageAllowlist: (process.env.LINUX_PACKAGE_ALLOWLIST ?? "")
    .split(/[\s,]+/)
    .map((value) => value.trim().toLowerCase())
    .filter((value) => /^[a-z0-9][a-z0-9+._-]{0,80}$/.test(value)),
  notificationWebhookUrls: (process.env.NOTIFICATION_WEBHOOK_URLS ?? "")
    .split(/[\s,]+/)
    .map((value) => value.trim())
    .filter(Boolean)
    .slice(0, 10),
  operationWorkerConcurrency: integerEnv("OPERATION_WORKER_CONCURRENCY", 2, 1, 16),
  operationWorkerPollMs: integerEnv("OPERATION_WORKER_POLL_MS", 500, 25, 30_000),
  operationLeaseTimeoutMs: integerEnv("OPERATION_LEASE_TIMEOUT_MS", 120_000, 1_000, 3_600_000),
  operationRetryBackoffMs: integerEnv("OPERATION_RETRY_BACKOFF_MS", 5_000, 25, 600_000),
  operationMaxRetryBackoffMs: integerEnv("OPERATION_MAX_RETRY_BACKOFF_MS", 60_000, 50, 3_600_000),
  tlsCertFile: process.env.TLS_CERT_FILE?.trim() || runtimeConfig.tls.certFile || "",
  tlsKeyFile: process.env.TLS_KEY_FILE?.trim() || runtimeConfig.tls.keyFile || "",
};

if (!["http:", "https:"].includes(new URL(config.publicUrl).protocol)) {
  throw new Error("PUBLIC_URL debe usar HTTP o HTTPS");
}

if (!Number.isInteger(config.port) || config.port < 1 || config.port > 65535) {
  throw new Error("PORT debe ser un puerto entre 1 y 65535");
}

const publicEndpoint = new URL(config.publicUrl);
if (publicEndpoint.username || publicEndpoint.password || publicEndpoint.pathname !== "/" || publicEndpoint.search || publicEndpoint.hash) {
  throw new Error("PUBLIC_URL debe ser un origen sin credenciales, ruta, consulta ni fragmento");
}
config.publicUrl = publicEndpoint.origin;

const loopback = ["localhost", "127.0.0.1", "::1", "[::1]"];
// Durante la instalación (aún sin administrador ni datos), se permite HTTP en la red
// para poder abrir el asistente desde otro equipo. Una vez instalado, HTTP sigue
// limitado a localhost y se exige HTTPS para acceso remoto.
if (config.installed && !config.isHttps && (!loopback.includes(config.bindHost) || !loopback.includes(publicEndpoint.hostname))) {
  throw new Error("El modo HTTP está limitado a localhost. Configura HTTPS para otros hosts.");
}

if (config.sessionSecret.length < 32 || /^replace-(?:with|this)-/.test(config.sessionSecret)) {
  throw new Error("SESSION_SECRET debe ser un secreto propio de al menos 32 caracteres");
}

// Si la base es externa debe venir configurada; si es embebida, index.ts la arranca
// y fija DATABASE_URL antes de cargar el servidor.
if (config.installed && runtimeConfig.database.mode === "external" && !config.databaseUrl) {
  throw new Error("La base de datos no está configurada. Completa la instalación.");
}

if (config.env === "production") {
  if (!config.isHttps) throw new Error("PUBLIC_URL debe usar HTTPS en producción");
  const hasOidc = Boolean(config.oidcIssuerUrl && config.oidcClientId && config.oidcClientSecret);
  if (!hasOidc && !wizardLocalAdmin) {
    throw new Error("OIDC_ISSUER_URL, OIDC_CLIENT_ID y OIDC_CLIENT_SECRET son obligatorios en producción");
  }
  if (config.oidcIssuerUrl && !config.oidcIssuerUrl.startsWith("https://")) throw new Error("OIDC_ISSUER_URL debe usar HTTPS en producción");
  if (!config.tlsCertFile || !config.tlsKeyFile) {
    throw new Error("TLS_CERT_FILE y TLS_KEY_FILE son obligatorios en producción");
  }
  if (!config.credentialKey) throw new Error("CREDENTIAL_ENCRYPTION_KEY es obligatorio en producción");
  if (config.localAuthEnabled && !wizardLocalAdmin) throw new Error("LOCAL_AUTH_ENABLED debe estar desactivado en producción");
}

export function readTlsMaterial() {
  if (!config.tlsCertFile || !config.tlsKeyFile) {
    throw new Error("Se necesita un certificado TLS y su clave privada para iniciar el panel");
  }
  return {
    cert: readFileSync(resolve(workspaceRoot, config.tlsCertFile)),
    key: readFileSync(resolve(workspaceRoot, config.tlsKeyFile)),
  };
}
