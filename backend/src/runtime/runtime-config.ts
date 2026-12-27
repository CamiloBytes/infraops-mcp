import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { ensureRuntimeDirectory, runtimeDirectory } from "./runtime-dir.js";

const CONFIG_FILE_NAME = "config.json";

const secretsSchema = z.object({
  sessionSecret: z.string().min(32),
  credentialKey: z.string().min(1),
});

const databaseSchema = z.object({
  mode: z.enum(["embedded", "external"]),
  url: z.string().optional(),
});

const tlsSchema = z.object({
  mode: z.enum(["selfsigned", "custom"]),
  certFile: z.string().optional(),
  keyFile: z.string().optional(),
});

const adminSchema = z.object({
  email: z.string().email(),
  passwordHash: z.string().min(1),
});

const runtimeConfigSchema = z.object({
  version: z.literal(1),
  installed: z.boolean(),
  deployment: z.enum(["docker", "native"]).default("native"),
  database: databaseSchema.default({ mode: "embedded" }),
  publicUrl: z.string().optional(),
  tls: tlsSchema.default({ mode: "selfsigned" }),
  admin: adminSchema.optional(),
  secrets: secretsSchema,
});

export type RuntimeSecrets = z.infer<typeof secretsSchema>;
export type RuntimeDatabase = z.infer<typeof databaseSchema>;
export type RuntimeTls = z.infer<typeof tlsSchema>;
export type RuntimeConfig = z.infer<typeof runtimeConfigSchema>;

function generateSessionSecret(): string {
  return randomBytes(32).toString("hex");
}

function generateCredentialKey(): string {
  return randomBytes(32).toString("base64");
}

function writeConfigAtomically(filePath: string, config: RuntimeConfig): void {
  const temporary = `${filePath}.tmp`;
  writeFileSync(temporary, `${JSON.stringify(config, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  chmodSync(temporary, 0o600);
  renameSync(temporary, filePath);
}

interface ResolvedSecret {
  value: string;
  generated: boolean;
}

function resolveSecret(environmentName: string, stored: string | undefined, generate: () => string): ResolvedSecret {
  const fromEnvironment = process.env[environmentName]?.trim();
  if (fromEnvironment) return { value: fromEnvironment, generated: false };
  if (stored) return { value: stored, generated: false };
  return { value: generate(), generated: true };
}

/**
 * Carga la configuración de ejecución. Prioridad por secreto:
 * variable de entorno → archivo `config.json` → generación automática.
 *
 * Solo se escribe el archivo cuando se generó al menos un secreto nuevo,
 * así el arranque es idempotente y no pisa secretos provenientes del entorno.
 */
export function loadRuntimeConfig(): RuntimeConfig {
  const filePath = join(runtimeDirectory(), CONFIG_FILE_NAME);

  let stored: RuntimeConfig | undefined;
  if (existsSync(filePath)) {
    const raw = readFileSync(filePath, "utf8");
    let data: unknown;
    try {
      data = JSON.parse(raw);
    } catch {
      throw new Error(`El archivo de configuración de ejecución (${filePath}) no contiene JSON válido.`);
    }
    const parsed = runtimeConfigSchema.safeParse(data);
    if (!parsed.success) {
      throw new Error(`El archivo de configuración de ejecución (${filePath}) tiene un formato inesperado.`);
    }
    stored = parsed.data;
  }

  const session = resolveSecret("SESSION_SECRET", stored?.secrets.sessionSecret, generateSessionSecret);
  const credential = resolveSecret("CREDENTIAL_ENCRYPTION_KEY", stored?.secrets.credentialKey, generateCredentialKey);
  const installedFromEnvironment = process.env.INFRAOPS_INSTALLED?.trim();
  const installed = installedFromEnvironment === "true"
    ? true
    : installedFromEnvironment === "false"
      ? false
      : stored?.installed ?? false;
  const databaseMode = process.env.INFRAOPS_DATABASE_MODE?.trim();
  const database = databaseMode === "external"
    ? { mode: "external" as const, url: process.env.DATABASE_URL?.trim() || stored?.database.url }
    : databaseMode === "embedded"
      ? { mode: "embedded" as const }
      : stored?.database ?? { mode: "embedded" as const };

  const config: RuntimeConfig = {
    version: 1,
    installed,
    deployment: stored?.deployment ?? "native",
    database,
    publicUrl: stored?.publicUrl,
    tls: stored?.tls ?? { mode: "selfsigned" },
    admin: stored?.admin,
    secrets: { sessionSecret: session.value, credentialKey: credential.value },
  };

  if (session.generated || credential.generated) {
    ensureRuntimeDirectory();
    writeConfigAtomically(filePath, config);
  }

  return config;
}

/** Aplica una actualización a la configuración y la persiste de forma atómica. */
export function updateRuntimeConfig(update: (current: RuntimeConfig) => RuntimeConfig): RuntimeConfig {
  const current = loadRuntimeConfig();
  const next = update(current);
  ensureRuntimeDirectory();
  writeConfigAtomically(join(runtimeDirectory(), CONFIG_FILE_NAME), next);
  return next;
}
