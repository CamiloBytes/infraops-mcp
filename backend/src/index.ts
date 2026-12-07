import { once } from "node:events";
import http from "node:http";
import https from "node:https";
import { app, defaultSessionStore } from "./app.js";
import { config, readTlsMaterial } from "./config.js";
import { prisma } from "./models/prisma.js";
import { sessionPool } from "./models/session-pool.js";
import { validateCredentialEncryptionKey } from "./crypto.js";
import { attachTerminalGateway } from "./controllers/terminal-controller.js";
import { infrastructureRepository } from "./models/prisma-infrastructure-repository.js";
import { InfrastructureService } from "./services/infrastructure-service.js";
import { connectors } from "./connectors/index.js";

validateCredentialEncryptionKey();
const server = config.isHttps ? https.createServer(readTlsMaterial(), app) : http.createServer(app);
const terminalGateway = attachTerminalGateway(server, infrastructureRepository, new InfrastructureService(infrastructureRepository, connectors), defaultSessionStore);
sessionPool.on("error", () => console.error("PostgreSQL interrumpió una conexión inactiva del pool de sesiones."));

async function closeDatabase() {
  const results = await Promise.allSettled([prisma.$disconnect(), sessionPool.end()]);
  if (results.some((result) => result.status === "rejected")) {
    console.error("No se pudieron cerrar todas las conexiones de PostgreSQL.");
    process.exitCode = 1;
  }
}

try {
  await prisma.$connect();
  await prisma.$queryRaw`SELECT 1`;
  server.listen(config.port, config.bindHost);
  await once(server, "listening");
  console.info(`InfraOps escucha en ${config.bindHost}:${config.port}. URL pública: ${config.publicUrl}`);
} catch (error) {
  const code = typeof error === "object" && error && "code" in error ? error.code : undefined;
  const message = code === "EADDRINUSE" ? "puerto ocupado" : code === "EACCES" ? "sin permisos de escucha" : "revisa PostgreSQL y la configuración de escucha";
  console.error(`No se pudo iniciar InfraOps: ${message}.`);
  process.exitCode = 1;
  await closeDatabase();
}

let stopping = false;
function shutdown(signal: string) {
  if (stopping) return;
  stopping = true;
  console.info(`Cierre solicitado: ${signal}`);
  terminalGateway.close();
  const deadline = setTimeout(() => process.exit(1), 10_000).unref();
  server.close((error) => {
    if (error) process.exitCode = 1;
    void closeDatabase().finally(() => clearTimeout(deadline));
  });
}

if (server.listening) {
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}
