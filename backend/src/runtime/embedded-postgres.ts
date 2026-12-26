import EmbeddedPostgres from "embedded-postgres";
import { spawnSync } from "node:child_process";
import { createServer } from "node:net";
import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runtimeDirectory } from "./runtime-dir.js";

export interface EmbeddedPostgresHandle {
  databaseUrl: string;
  stop: () => Promise<void>;
}

/**
 * Inicia una instancia de PostgreSQL embebida en el directorio de runtime.
 * Devuelve la DATABASE_URL y una función `stop` para apagar la base al cerrar la app.
 */
export async function startEmbeddedPostgres(): Promise<EmbeddedPostgresHandle> {
  const port = await findAvailablePort();
  const user = "infraops";
  const database = "infraops";
  const password = randomBytes(24).toString("hex");

  const dataDir = join(runtimeDirectory(), "postgres-data");
  mkdirSync(dataDir, { recursive: true });

  const pg = new EmbeddedPostgres({
    databaseDir: dataDir,
    port,
    user,
    password,
    authMethod: "scram-sha-256",
    persistent: true,
    onLog: (message) => console.info(`[embedded-postgres] ${message}`),
    onError: (error) => console.error(`[embedded-postgres] ${error}`),
  });

  await pg.initialise();
  await pg.start();

  // Crear la base de datos (conectarse primero a la base 'postgres')
  const bootstrap = pg.getPgClient("postgres", "127.0.0.1");
  await bootstrap.connect();
  try {
    await bootstrap.query(`CREATE DATABASE ${database}`);
  } finally {
    await bootstrap.end();
  }

  const databaseUrl = `postgresql://${user}:${password}@127.0.0.1:${port}/${database}`;

  return {
    databaseUrl,
    stop: async () => {
      await pg.stop();
    },
  };
}

/** Encuentra un puerto TCP disponible en localhost. */
async function findAvailablePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.unref();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as { port: number };
      server.close(() => resolve(port));
    });
  });
}

/** Ejecuta `prisma migrate deploy` contra la base de datos indicada. */
export function runMigrations(databaseUrl: string): void {
  const require = createRequire(import.meta.url);
  const prismaCli = join(require.resolve("prisma/package.json"), "..", "build", "index.js");
  const result = spawnSync(process.execPath, [prismaCli, "migrate", "deploy"], {
    cwd: join(import.meta.dirname, "..", ".."),
    env: { ...process.env, DATABASE_URL: databaseUrl, CI: "true", CHECKPOINT_DISABLE: "1" },
    encoding: "utf8",
    windowsHide: true,
    timeout: 120_000,
  });
  if (result.status !== 0) {
    throw new Error(`prisma migrate deploy falló: ${result.stderr ?? result.stdout}`);
  }
}
