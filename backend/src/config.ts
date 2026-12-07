import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { workspaceRoot } from "./load-env.js";

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Falta configurar ${name}`);
  return value;
}

export const config = {
  env: process.env.NODE_ENV ?? "development",
  port: Number(process.env.PORT ?? 3000),
  bindHost: process.env.BIND_HOST ?? (process.env.NODE_ENV === "production" ? "0.0.0.0" : "127.0.0.1"),
  databaseUrl: required("DATABASE_URL"),
  sessionSecret: required("SESSION_SECRET"),
  credentialKey: process.env.CREDENTIAL_ENCRYPTION_KEY ?? "",
  publicUrl: process.env.PUBLIC_URL ?? "http://localhost:5173",
  isHttps: new URL(process.env.PUBLIC_URL ?? "http://localhost:5173").protocol === "https:",
  localAuthEnabled: process.env.LOCAL_AUTH_ENABLED === "true",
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
  powershellBin: process.env.POWERSHELL_BIN ?? "pwsh",
  tlsCertFile: process.env.TLS_CERT_FILE ?? "",
  tlsKeyFile: process.env.TLS_KEY_FILE ?? "",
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
if (!config.isHttps && (!loopback.includes(config.bindHost) || !loopback.includes(publicEndpoint.hostname))) {
  throw new Error("El modo HTTP está limitado a localhost. Configura HTTPS para otros hosts.");
}

if (config.sessionSecret.length < 32 || /^replace-(?:with|this)-/.test(config.sessionSecret)) {
  throw new Error("SESSION_SECRET debe ser un secreto propio de al menos 32 caracteres");
}

if (config.env === "production") {
  if (!config.isHttps) throw new Error("PUBLIC_URL debe usar HTTPS en producción");
  if (!config.oidcIssuerUrl || !config.oidcClientId || !config.oidcClientSecret) {
    throw new Error("OIDC_ISSUER_URL, OIDC_CLIENT_ID y OIDC_CLIENT_SECRET son obligatorios en producción");
  }
  if (!config.oidcIssuerUrl.startsWith("https://")) throw new Error("OIDC_ISSUER_URL debe usar HTTPS en producción");
  if (!config.tlsCertFile || !config.tlsKeyFile) {
    throw new Error("TLS_CERT_FILE y TLS_KEY_FILE son obligatorios en producción");
  }
  if (!config.credentialKey) throw new Error("CREDENTIAL_ENCRYPTION_KEY es obligatorio en producción");
  if (config.localAuthEnabled) throw new Error("LOCAL_AUTH_ENABLED debe estar desactivado en producción");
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
