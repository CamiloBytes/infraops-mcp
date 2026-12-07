import { prisma } from "./models/prisma.js";
import { seedLocalTestUsers } from "./seed.js";

const args = process.argv.slice(2);
try {
  if (args.length > 1 || (args.length === 1 && args[0] !== "--create-only")) {
    throw new Error("El seed admite solo la opción --create-only");
  }
  await seedLocalTestUsers(args.includes("--create-only"));
  console.info("Perfiles locales preparados.");
} catch (error) {
  const userMessage = error instanceof Error && error.constructor === Error;
  console.error(userMessage ? error.message : "Falló el seed local. Revisa las migraciones y los usuarios existentes.");
  process.exitCode = 1;
} finally {
  await prisma.$disconnect();
}
