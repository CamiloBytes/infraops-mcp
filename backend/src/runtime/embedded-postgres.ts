import EmbeddedPostgres from "embedded-postgres";
import { spawnSync } from "node:child_process";
import { createServer } from "node:net";
import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runtimeDirectory } from "./runtime-dir.js";

export interface EmbeddedPostgresHandle {
  databaseUrl: string;
  stop: () => Promise<void>;
}

/**
 * Inicia una instancia de PostgreSQL embebida en el directorio de runtime.
 * Devuelve la DATABASE_URL y una función `stop` para apagar la base al cerrar la app.
 *
 * - Solo ejecuta `initdb` la primera vez (marca `PG_VERSION`).
 * - Persiste la contraseña en `postgres-password` (0600) para poder reiniciar el clúster.
 * - Crea la base `infraops` solo si no existe.
 */
export async function startEmbeddedPostgres(): Promise<EmbeddedPostgresHandle> {
  const port = await findAvailablePort();
  const user = "infraops";
  const database = "infraops";

  const runtimeDir = runtimeDirectory();
  mkdirSync(runtimeDir, { recursive: true });

  const dataDir = join(runtimeDir, "postgres-data");
  const passwordPath = join(runtimeDir, "postgres-password");
  const isInitialised = existsSync(join(dataDir, "PG_VERSION"));

  if (!isInitialised && existsSync(dataDir)) {
    const entries = readdirSync(dataDir);
    if (entries.length > 0) {
      throw new Error(
        `El directorio de PostgreSQL embebido (${dataDir}) existe pero está incompleto o corrupto. ` +
        "Elimínalo o restaura un respaldo para que la aplicación lo pueda inicializar de nuevo.",
      );
    }
  }

  let password: string;
  if (isInitialised) {
    if (!existsSync(passwordPath)) {
      throw new Error(`Falta el archivo de contraseña de PostgreSQL embebido (${passwordPath}).`);
    }
    password = readFileSync(passwordPath, "utf8").trim();
    if (!password) throw new Error(`El archivo de contraseña de PostgreSQL embebido (${passwordPath}) está vacío.`);
  } else if (existsSync(passwordPath)) {
    password = readFileSync(passwordPath, "utf8").trim() || randomBytes(24).toString("hex");
  } else {
    password = randomBytes(24).toString("hex");
  }

  writeFileSync(passwordPath, `${password}\n`, { encoding: "utf8", mode: 0o600 });
  try { chmodSync(passwordPath, 0o600); } catch { /* Windows ignora permisos POSIX */ }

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

  if (!isInitialised) await pg.initialise();
  await pg.start();

  // Crear la base de datos solo si aún no existe (conectarse primero a 'postgres')
  const bootstrap = pg.getPgClient("postgres", "127.0.0.1");
  await bootstrap.connect();
  try {
    const existing = await bootstrap.query("SELECT 1 FROM pg_database WHERE datname = $1", [database]);
    if (existing.rowCount === 0) {
      await bootstrap.query(`CREATE DATABASE ${database}`);
    }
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
