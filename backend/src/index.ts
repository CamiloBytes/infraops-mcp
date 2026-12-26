import { config } from "./config.js";
import { loadRuntimeConfig, startEmbeddedPostgres, runMigrations } from "./runtime/index.js";
import bcrypt from "bcryptjs";

async function createInitialAdmin(admin: { email: string; passwordHash: string }): Promise<void> {
  const { prisma } = await import("./models/prisma.js");
  await prisma.user.upsert({
    where: { provider_subject: { provider: "local", subject: admin.email } },
    create: {
      provider: "local",
      subject: admin.email,
      email: admin.email,
      displayName: "Administrador",
      role: "root",
      passwordHash: admin.passwordHash,
    },
    update: {},
  });
}

async function startNormalMode(): Promise<void> {
  const runtimeConfig = loadRuntimeConfig();

  let embeddedHandle: Awaited<ReturnType<typeof startEmbeddedPostgres>> | undefined;

  try {
    let databaseUrl: string;
    if (runtimeConfig.database.mode === "embedded") {
      embeddedHandle = await startEmbeddedPostgres();
      databaseUrl = embeddedHandle.databaseUrl;
    } else {
      databaseUrl = runtimeConfig.database.url ?? "";
      if (!databaseUrl) throw new Error("La base de datos externa no está configurada.");
    }
    process.env.DATABASE_URL = databaseUrl;

    // Aplica migraciones automáticamente en ambos modos (embebido y externo).
    runMigrations(databaseUrl);

    if (runtimeConfig.admin) {
      await createInitialAdmin({
        email: runtimeConfig.admin.email,
        passwordHash: runtimeConfig.admin.passwordHash,
      });
    }

    const { startServer } = await import("./start.js");
    await startServer();
  } catch (error) {
    if (embeddedHandle) await embeddedHandle.stop().catch(() => undefined);
    throw error;
  }
}

if (!config.installed) {
  const { startSetupServer } = await import("./setup/index.js");
  await startSetupServer();
} else {
  await startNormalMode();
}
