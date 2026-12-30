import { once } from "node:events";
import http from "node:http";
import https from "node:https";
import { hostname } from "node:os";
import { app, defaultSessionStore, publicDirectory } from "./app.js";
import { config, readTlsMaterial } from "./config.js";
import { validateCredentialEncryptionKey } from "./crypto.js";
import { prisma, infrastructureRepository, sessionPool } from "./models/index.js";
import { InfrastructureService, replaceRolePermissionOverrides } from "./services/index.js";
import { connectors } from "./connectors/index.js";
import { attachUpgradeRouter, createRealtimeGateway, createTerminalGateway } from "./controllers/index.js";
import { OperationWorker } from "./operations/worker.js";
import { operationCatalogIntegrity, verifyOperationCatalogIntegrity } from "./operations/catalog.js";
import { instrumentRepository } from "./realtime/audit.js";
import type { RealtimeHub } from "./realtime/hub.js";

export async function startServer(): Promise<void> {
  validateCredentialEncryptionKey();
  if (config.operationCatalogDigest) verifyOperationCatalogIntegrity(config.operationCatalogDigest);
  const server = config.isHttps ? https.createServer(readTlsMaterial(), app) : http.createServer(app);
  const realtime = app.locals.realtime as RealtimeHub;
  const workerService = new InfrastructureService(instrumentRepository(infrastructureRepository, realtime), connectors, undefined, realtime);
  const operationWorker = new OperationWorker(workerService, {
    workerId: `worker-${hostname()}-${process.pid}`.slice(0, 120),
    concurrency: config.operationWorkerConcurrency,
    pollIntervalMs: config.operationWorkerPollMs,
  });
  const terminalGateway = createTerminalGateway(new InfrastructureService(infrastructureRepository, connectors), defaultSessionStore);
  const realtimeGateway = createRealtimeGateway(realtime, new InfrastructureService(infrastructureRepository, connectors), defaultSessionStore);
  const detachUpgrades = attachUpgradeRouter(server, {
    "/api/terminal": terminalGateway.upgrade,
    "/api/events": realtimeGateway.upgrade,
  });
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
    replaceRolePermissionOverrides(await infrastructureRepository.listRolePermissions());
    operationWorker.start();
    server.listen(config.port, config.bindHost);
    await once(server, "listening");
    console.info(`InfraOps escucha en ${config.bindHost}:${config.port}. URL pública: ${config.publicUrl}. Frontend: ${publicDirectory}. Catálogo operaciones: ${operationCatalogIntegrity.algorithm}:${operationCatalogIntegrity.digest}`);
  } catch (error) {
    const code = typeof error === "object" && error && "code" in error ? error.code : undefined;
    const message = code === "EADDRINUSE" ? "puerto ocupado" : code === "EACCES" ? "sin permisos de escucha" : "revisa PostgreSQL y la configuración de escucha";
    console.error(`No se pudo iniciar InfraOps: ${message}.`);
    process.exitCode = 1;
    await operationWorker.stop(1_000);
    await closeDatabase();
  }

  let stopping = false;
  function shutdown(signal: string) {
    if (stopping) return;
    stopping = true;
    console.info(`Cierre solicitado: ${signal}`);
    detachUpgrades();
    terminalGateway.close();
    realtimeGateway.close();
    const deadline = setTimeout(() => process.exit(1), 10_000).unref();
    server.close((error) => {
      if (error) process.exitCode = 1;
      void operationWorker.stop(8_000).finally(() => closeDatabase().finally(() => clearTimeout(deadline)));
    });
  }

  if (server.listening) {
    process.on("SIGINT", () => shutdown("SIGINT"));
    process.on("SIGTERM", () => shutdown("SIGTERM"));
  }
}
