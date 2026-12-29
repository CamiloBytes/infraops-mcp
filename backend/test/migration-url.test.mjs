import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";

Object.assign(process.env, {
  NODE_ENV: "test",
  PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
});

const { migrationDatabaseUrl } = await import("../dist/runtime/embedded-postgres.js");

test("migraciones: Neon pooler usa el endpoint directo; directo y otros hosts no cambian", () => {
  assert.equal(
    migrationDatabaseUrl("postgresql://user:pass@ep-morning-cell-bnrf12xd-pooler.c-10.us-east-2.aws.neon.tech/neondb?sslmode=require&pgbouncer=true"),
    "postgresql://user:pass@ep-morning-cell-bnrf12xd.c-10.us-east-2.aws.neon.tech/neondb?sslmode=require",
  );
  assert.equal(
    migrationDatabaseUrl("postgresql://user:pass@ep-morning-cell-bnrf12xd.c-10.us-east-2.aws.neon.tech/neondb?sslmode=require"),
    "postgresql://user:pass@ep-morning-cell-bnrf12xd.c-10.us-east-2.aws.neon.tech/neondb?sslmode=require",
  );
  assert.equal(
    migrationDatabaseUrl("postgresql://user:pass@db.example.test:5432/infraops"),
    "postgresql://user:pass@db.example.test:5432/infraops",
  );
  assert.equal(
    migrationDatabaseUrl("postgresql://user:pass@ep-x-pooler.us-east-2.aws.neon.tech/neondb", "postgresql://direct.example/db"),
    "postgresql://direct.example/db",
  );
});
