import EmbeddedPostgres from "embedded-postgres";
import { spawnSync } from "node:child_process";
import { createServer } from "node:net";
import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { Client } from "pg";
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

/**
 * Las migraciones necesitan conexión directa: los poolers tipo PgBouncer/Neon
 * mantienen sesiones abiertas y pueden retener el advisory lock de Prisma.
 */
export function migrationDatabaseUrl(databaseUrl: string, explicitDirectUrl?: string): string {
  const explicit = explicitDirectUrl?.trim() || process.env.DIRECT_DATABASE_URL?.trim() || process.env.DIRECT_URL?.trim();
  if (explicit) return explicit;
  try {
    const url = new URL(databaseUrl);
    if (url.hostname.endsWith(".neon.tech") && url.hostname.includes("-pooler.")) {
      url.hostname = url.hostname.replace("-pooler.", ".");
      url.searchParams.delete("pgbouncer");
    }
    return url.toString();
  } catch {
    return databaseUrl;
  }
}

async function clearStaleMigrationLock(databaseUrl: string): Promise<boolean> {
  const client = new Client({ connectionString: databaseUrl, connectionTimeoutMillis: 8_000 });
  try {
    await client.connect();
    const locked = await client.query<{ pid: number }>(
      "SELECT a.pid FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid WHERE l.locktype = 'advisory' AND l.objid = 72707369 AND a.pid <> pg_backend_pid()",
    );
    let terminated = false;
    for (const row of locked.rows) {
      try {
        const result = await client.query<{ terminated: boolean }>("SELECT pg_terminate_backend($1) AS terminated", [row.pid]);
        if (result.rows[0]?.terminated) terminated = true;
      } catch {
        // Sin permisos para terminar la sesión: se reintenta la migración igualmente.
      }
    }
    return terminated;
  } catch {
    return false;
  } finally {
    await client.end().catch(() => undefined);
  }
}

/** Ejecuta `prisma migrate deploy` contra la base de datos indicada (con endpoint directo y limpieza de locks huérfanos). */
export async function runMigrations(databaseUrl: string): Promise<void> {
  const require = createRequire(import.meta.url);
  const prismaCli = join(require.resolve("prisma/package.json"), "..", "build", "index.js");
  const targetUrl = migrationDatabaseUrl(databaseUrl);
  const attempt = () => spawnSync(process.execPath, [prismaCli, "migrate", "deploy"], {
    cwd: join(import.meta.dirname, "..", ".."),
    env: { ...process.env, DATABASE_URL: targetUrl, CI: "true", CHECKPOINT_DISABLE: "1" },
    encoding: "utf8",
    windowsHide: true,
    timeout: 120_000,
  });
  let result = attempt();
  if (result.status !== 0) {
    const output = `${result.stderr ?? ""}\n${result.stdout ?? ""}`;
    if (/P1002|advisory lock|pg_advisory_lock/i.test(output)) {
      const cleared = await clearStaleMigrationLock(targetUrl);
      if (cleared) {
        await new Promise((resolve) => setTimeout(resolve, 500));
        result = attempt();
      }
    }
  }
  if (result.status !== 0) {
    throw new Error(`prisma migrate deploy falló: ${result.stderr ?? result.stdout}`);
  }
}
