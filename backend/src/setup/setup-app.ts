import { once } from "node:events";
import http from "node:http";
import bcrypt from "bcryptjs";
import express from "express";
import { Client } from "pg";
import { z } from "zod";
import { config } from "../config.js";
import {
  generateSelfSignedCertificate,
  loadRuntimeConfig,
  storeCertificate,
  updateRuntimeConfig,
  type SubjectAltName,
} from "../runtime/index.js";
import { renderWizardPage } from "./wizard-page.js";

class SetupError extends Error {}

export interface SetupDependencies {
  verifyDatabase?: (url: string) => Promise<void>;
  hashPassword?: (password: string) => Promise<string>;
}

const publicUrlSchema = z.string().refine((value) => {
  try {
    const url = new URL(value);
    return (url.protocol === "http:" || url.protocol === "https:")
      && url.pathname === "/" && !url.search && !url.hash && !url.username && !url.password;
  } catch {
    return false;
  }
}, "La URL pública debe ser un origen HTTP o HTTPS sin ruta ni credenciales.");

const setupPayloadSchema = z.object({
  deployment: z.enum(["docker", "native"]),
  database: z.enum(["local", "external"]),
  databaseUrl: z.string().optional(),
  publicUrl: publicUrlSchema,
  adminEmail: z.string().email(),
  adminPassword: z.string().min(8).max(256),
});

const loopbackHosts = ["localhost", "127.0.0.1", "::1", "[::1]"];

/** Tras instalar, el acceso desde otra máquina exige HTTPS (HTTP queda solo para localhost). */
function validatePublicUrlForInstalledMode(publicUrl: string): void {
  const url = new URL(publicUrl);
  if (url.protocol === "http:" && !loopbackHosts.includes(url.hostname)) {
    throw new SetupError(`Para acceder desde otra máquina usa HTTPS, por ejemplo https://${url.host}.`);
  }
}

async function defaultVerifyDatabase(url: string): Promise<void> {
  const client = new Client({ connectionString: url, connectionTimeoutMillis: 5000 });
  try {
    await client.connect();
    await client.query("SELECT 1");
  } catch {
    throw new SetupError("No se pudo conectar a la base de datos externa. Revisa la URL y las credenciales.");
  } finally {
    await client.end().catch(() => undefined);
  }
}

async function defaultHashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, 12);
}

function deriveSubjectAltNames(publicUrl: string): { commonName: string; altNames: SubjectAltName[] } {
  const hostname = new URL(publicUrl).hostname;
  if (hostname === "localhost") {
    return { commonName: hostname, altNames: [{ type: 2, value: "localhost" }, { type: 7, ip: "127.0.0.1" }, { type: 7, ip: "::1" }] };
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    return { commonName: hostname, altNames: [{ type: 7, ip: hostname }] };
  }
  return { commonName: hostname, altNames: [{ type: 2, value: hostname }] };
}

async function completeSetup(body: unknown, dependencies: SetupDependencies): Promise<{ ok: true; restart: true; publicUrl: string }> {
  const parsed = setupPayloadSchema.safeParse(body);
  if (!parsed.success) {
    throw new SetupError(parsed.error.issues[0]?.message ?? "Datos de instalación inválidos.");
  }
  const payload = parsed.data;
  validatePublicUrlForInstalledMode(payload.publicUrl);

  if (payload.database === "external") {
    if (!payload.databaseUrl?.trim()) {
      throw new SetupError("Indica la URL de la base de datos externa.");
    }
    if (!/^postgres(?:ql)?:\/\//i.test(payload.databaseUrl.trim())) {
      throw new SetupError("La URL externa debe ser de PostgreSQL: empieza por postgresql:// o postgres://");
    }
    await (dependencies.verifyDatabase ?? defaultVerifyDatabase)(payload.databaseUrl);
  }

  const passwordHash = await (dependencies.hashPassword ?? defaultHashPassword)(payload.adminPassword);

  const { commonName, altNames } = deriveSubjectAltNames(payload.publicUrl);
  const { cert, key } = await generateSelfSignedCertificate(commonName, altNames);
  const stored = storeCertificate(cert, key);

  updateRuntimeConfig((current) => ({
    ...current,
    installed: true,
    deployment: payload.deployment,
    database: payload.database === "external" ? { mode: "external", url: payload.databaseUrl } : { mode: "embedded" },
    publicUrl: payload.publicUrl,
    tls: { mode: "selfsigned", certFile: stored.certFile, keyFile: stored.keyFile },
    admin: { email: payload.adminEmail, passwordHash },
  }));

  return { ok: true, restart: true, publicUrl: payload.publicUrl };
}

export function createSetupApp(dependencies: SetupDependencies = {}): express.Express {
  const app = express();
  app.disable("x-powered-by");

  app.use((_request, response, next) => {
    response.setHeader("X-Content-Type-Options", "nosniff");
    response.setHeader("X-Frame-Options", "DENY");
    response.setHeader("Referrer-Policy", "no-referrer");
    next();
  });

  app.use(express.json({ limit: "64kb" }));

  app.get("/", (_request, response) => {
    response.setHeader("Content-Type", "text/html; charset=utf-8");
    response.setHeader("Cache-Control", "no-store");
    response.send(renderWizardPage());
  });

  app.get("/api/setup", (_request, response) => {
    const current = loadRuntimeConfig();
    response.json({
      installed: current.installed,
      deployment: current.deployment,
      database: current.database.mode,
      publicUrl: current.publicUrl ?? null,
    });
  });

  app.post("/api/setup", async (request, response) => {
    try {
      const result = await completeSetup(request.body, dependencies);
      response.status(200).json(result);
    } catch (error) {
      if (error instanceof SetupError) {
        response.status(400).json({ error: error.message });
        return;
      }
      console.error("Error inesperado durante la instalación:", error);
      response.status(500).json({ error: "No se pudo completar la instalación." });
    }
  });

  return app;
}

export async function startSetupServer(): Promise<void> {
  const server = http.createServer(createSetupApp());
  server.listen(config.port, config.bindHost);
  await once(server, "listening");
  const displayHost = config.bindHost === "0.0.0.0" || config.bindHost === "::" ? "<IP-de-este-equipo>" : config.bindHost;
  console.info(`InfraOps está en modo instalación. Abre http://${displayHost}:${config.port} para configurarlo.`);

  let stopping = false;
  function shutdown(signal: string) {
    if (stopping) return;
    stopping = true;
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 10_000).unref();
    console.info(`Cierre solicitado: ${signal}`);
  }
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}
