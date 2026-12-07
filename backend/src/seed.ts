import bcrypt from "bcryptjs";
import { config } from "./config.js";
import { prisma } from "./models/prisma.js";
import type { Role } from "./types/domain.js";

export async function seedLocalTestUsers(createOnly = false): Promise<void> {
  if (!["development", "test"].includes(config.env) || !config.localAuthEnabled) {
    throw new Error("El seed de usuarios locales solo se permite en desarrollo o pruebas con autenticación local");
  }
  const password = config.localTestPassword;
  if (password.length < 12 || Buffer.byteLength(password, "utf8") > 72 || password.startsWith("change-this-")) {
    throw new Error("Configura LOCAL_TEST_PASSWORD con una contraseña propia de 12 caracteres como mínimo y 72 bytes como máximo");
  }
  const passwordHash = await bcrypt.hash(password, 12);
  const accounts: Array<[string, string, Role]> = [
    ["root@infraops.test", "Root de prueba", "root"],
    ["admin@infraops.test", "Administrador de prueba", "admin"],
    ["operator@infraops.test", "Operador de prueba", "operator"],
    ["reader@infraops.test", "Lector de prueba", "reader"],
  ];
  await prisma.$transaction(accounts.map(([email, displayName, role]) => prisma.user.upsert({
    where: { provider_subject: { provider: "local", subject: email } },
    create: { provider: "local", subject: email, email, displayName, role, passwordHash },
    update: createOnly ? {} : { passwordHash },
  })));
}
