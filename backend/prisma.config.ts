import "./src/load-env.ts";
import { defineConfig } from "prisma/config";

export default defineConfig({
  schema: "prisma/schema.prisma",
  migrations: { path: "prisma/migrations", seed: "node dist/seed-cli.js" },
  datasource: { url: process.env.DATABASE_URL ?? "" },
});
