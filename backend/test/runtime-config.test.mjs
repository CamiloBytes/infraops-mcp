import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";

const runtimeDir = mkdtempSync(join(tmpdir(), "infraops-runtime-"));
process.env.INFRAOPS_RUNTIME_DIR = runtimeDir;
delete process.env.SESSION_SECRET;
delete process.env.CREDENTIAL_ENCRYPTION_KEY;

const { loadRuntimeConfig } = await import("../dist/runtime/runtime-config.js");
const { runtimeDirectory } = await import("../dist/runtime/runtime-dir.js");

const configFile = join(runtimeDir, "config.json");

after(() => {
  rmSync(runtimeDir, { recursive: true, force: true });
});

test("resuelve el directorio de runtime desde INFRAOPS_RUNTIME_DIR", () => {
  assert.equal(runtimeDirectory(), runtimeDir);
});

test("genera y persiste secretos en el primer arranque", () => {
  const config = loadRuntimeConfig();
  assert.equal(config.version, 1);
  assert.equal(config.installed, false);
  assert.ok(config.secrets.sessionSecret.length >= 32);
  assert.equal(Buffer.from(config.secrets.credentialKey, "base64").length, 32);

  const raw = readFileSync(configFile, "utf8");
  assert.match(raw, /"sessionSecret"/);
  assert.match(raw, /"installed"/);
});

test("conserva los secretos entre cargas (no los regenera)", () => {
  const first = loadRuntimeConfig();
  const second = loadRuntimeConfig();
  assert.deepEqual(second.secrets, first.secrets);
});

test("las variables de entorno tienen prioridad sobre el archivo", () => {
  const session = randomBytes(32).toString("hex");
  const key = randomBytes(32).toString("base64");
  process.env.SESSION_SECRET = session;
  process.env.CREDENTIAL_ENCRYPTION_KEY = key;
  try {
    const config = loadRuntimeConfig();
    assert.equal(config.secrets.sessionSecret, session);
    assert.equal(config.secrets.credentialKey, key);
  } finally {
    delete process.env.SESSION_SECRET;
    delete process.env.CREDENTIAL_ENCRYPTION_KEY;
  }
});

test("INFRAOPS_INSTALLED permite forzar el modo instalado por variables de entorno", () => {
  process.env.INFRAOPS_INSTALLED = "true";
  try {
    assert.equal(loadRuntimeConfig().installed, true);
  } finally {
    delete process.env.INFRAOPS_INSTALLED;
  }
  process.env.INFRAOPS_INSTALLED = "false";
  try {
    assert.equal(loadRuntimeConfig().installed, false);
  } finally {
    delete process.env.INFRAOPS_INSTALLED;
  }
});

test("INFRAOPS_DATABASE_MODE permite forzar base externa usando DATABASE_URL", () => {
  process.env.INFRAOPS_DATABASE_MODE = "external";
  process.env.DATABASE_URL = "postgresql://infraops@postgres:5432/infraops";
  try {
    assert.deepEqual(loadRuntimeConfig().database, {
      mode: "external",
      url: "postgresql://infraops@postgres:5432/infraops",
    });
  } finally {
    delete process.env.INFRAOPS_DATABASE_MODE;
    delete process.env.DATABASE_URL;
  }
});

test("el archivo queda con permisos restrictivos (solo POSIX)", { skip: process.platform === "win32" }, () => {
  loadRuntimeConfig();
  const mode = statSync(configFile).mode & 0o777;
  assert.equal(mode, 0o600);
});

test("rechaza config.json corrupto o con forma inesperada", () => {
  writeFileSync(configFile, "{ no es json", "utf8");
  assert.throws(() => loadRuntimeConfig(), /no contiene JSON válido/);

  writeFileSync(configFile, JSON.stringify({ version: 2 }), "utf8");
  assert.throws(() => loadRuntimeConfig(), /formato inesperado/);

  rmSync(configFile, { force: true });
});
