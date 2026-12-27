import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { test } from "node:test";
import bcrypt from "bcryptjs";
import session from "express-session";

Object.assign(process.env, {
  NODE_ENV: "test",
  LOCAL_AUTH_ENABLED: "true",
  PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
});

const { createApp } = await import("../dist/app.js");
const { AUDIT_GENESIS_HASH, computeAuditHash, verifyAuditChain } = await import("../dist/audit-integrity.js");

const password = "password123";
const passwordHash = await bcrypt.hash(password, 4);
const adminId = randomUUID();
const readerId = randomUUID();
const admin = { id: adminId, email: "admin@test.local", displayName: "Admin", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const reader = { id: readerId, email: "reader@test.local", displayName: "Reader", role: "reader", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const users = [admin, reader];
const audits = [];

function appendAudit(actorId, eventType, targetType, targetId, details = {}) {
  const chainIndex = audits.length + 1;
  const previousHash = audits.length ? audits.at(-1).hash : AUDIT_GENESIS_HASH;
  const createdAt = new Date(Date.UTC(2026, 0, 1, 0, 0, chainIndex)).toISOString();
  const actor = users.find((user) => user.id === actorId);
  const entry = {
    id: randomUUID(),
    eventType,
    targetType: targetType ?? null,
    targetId: targetId ?? null,
    details,
    createdAt,
    email: actor?.email ?? null,
    displayName: actor?.displayName ?? null,
    actorId: actorId ?? null,
    chainIndex,
    previousHash,
    hash: computeAuditHash({
      chainIndex,
      previousHash,
      actorId: actorId ?? null,
      eventType,
      targetType: targetType ?? null,
      targetId: targetId ?? null,
      details,
      createdAt,
    }),
  };
  audits.push(entry);
  return entry;
}

appendAudit(adminId, "role.permission.updated", "role", "reader", { permission: "audit:read", enabled: true });
appendAudit(adminId, "server.updated", "server", "server-1", { name: "Demo" });

function matchesFilter(entry, filter = {}) {
  if (filter.eventType && entry.eventType !== filter.eventType) return false;
  if (filter.targetType && entry.targetType !== filter.targetType) return false;
  if (filter.targetId && entry.targetId !== filter.targetId) return false;
  if (filter.actor && !`${entry.email ?? ""} ${entry.displayName ?? ""}`.toLowerCase().includes(filter.actor.toLowerCase())) return false;
  if (filter.from && Date.parse(entry.createdAt) < Date.parse(filter.from)) return false;
  if (filter.to && Date.parse(entry.createdAt) > Date.parse(filter.to)) return false;
  return true;
}

const repository = {
  async getLocalUserCredentials(email) {
    const user = users.find((item) => item.email === email);
    return user ? { user, passwordHash } : null;
  },
  async getUserById(id) { return users.find((item) => item.id === id) ?? null; },
  async listUsers() { return users; },
  async addAudit(actorId, eventType, targetType, targetId, details = {}) {
    appendAudit(actorId, eventType, targetType, targetId, details);
  },
  async listAudit(limit = 100, filter = {}) {
    return audits.filter((entry) => matchesFilter(entry, filter)).slice().reverse().slice(0, limit);
  },
  async listAuditForExport(filter = {}, limit = 5000) {
    return audits.filter((entry) => matchesFilter(entry, filter)).slice().sort((left, right) => left.chainIndex - right.chainIndex).slice(0, limit);
  },
};

test("cadena de auditoría: valida, detecta alteración, salto y enlace roto", () => {
  const events = [
    { actorId: adminId, eventType: "a", targetType: null, targetId: null, details: { b: 1, a: 2 }, createdAt: new Date("2026-01-01T00:00:01Z") },
    { actorId: adminId, eventType: "b", targetType: "server", targetId: "s1", details: {}, createdAt: new Date("2026-01-01T00:00:02Z") },
  ];
  const chain = [];
  for (const [index, event] of events.entries()) {
    const chainIndex = index + 1;
    const previousHash = index === 0 ? AUDIT_GENESIS_HASH : chain[index - 1].hash;
    chain.push({ ...event, createdAt: event.createdAt.toISOString(), chainIndex, previousHash, hash: computeAuditHash({ ...event, chainIndex, previousHash }) });
  }
  const valid = verifyAuditChain(chain);
  assert.equal(valid.valid, true);
  assert.equal(valid.checked, 2);
  assert.equal(valid.lastHash, chain[1].hash);

  const tampered = chain.map((entry) => ({ ...entry, details: { ...entry.details } }));
  tampered[1].details.secretChange = true;
  assert.deepEqual(
    { valid: verifyAuditChain(tampered).valid, reason: verifyAuditChain(tampered).reason, brokenAt: verifyAuditChain(tampered).brokenAt },
    { valid: false, reason: "hash_mismatch", brokenAt: 2 },
  );

  const brokenLink = chain.map((entry) => ({ ...entry }));
  brokenLink[1].previousHash = "f".repeat(64);
  assert.equal(verifyAuditChain(brokenLink).reason, "previous_hash_mismatch");

  const gap = [chain[0], { ...chain[1], chainIndex: 3 }];
  assert.equal(verifyAuditChain(gap).reason, "sequence_gap");
});

test("API de auditoría: exporta JSONL/CSV, verifica cadena y exige permiso", async () => {
  const app = createApp({ repository, registry: {}, sessionStore: new session.MemoryStore() });
  const server = createServer(app).listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  async function request(path, { cookie } = {}) {
    const response = await fetch(base + path, {
      headers: { ...(cookie ? { cookie } : {}) },
    });
    const text = await response.text();
    return { status: response.status, headers: response.headers, text };
  }
  async function login(email) {
    const response = await fetch(base + "/api/auth/local", {
      method: "POST",
      headers: { "content-type": "application/json", origin: "http://localhost:5173" },
      body: JSON.stringify({ email, password }),
    });
    assert.equal(response.status, 200);
    return response.headers.get("set-cookie").split(";")[0];
  }
  try {
    const adminCookie = await login(admin.email);
    const jsonl = await request("/api/audit/export?eventType=role.permission.updated&format=jsonl", { cookie: adminCookie });
    assert.equal(jsonl.status, 200);
    assert.match(jsonl.headers.get("content-type"), /application\/x-ndjson/);
    assert.match(jsonl.headers.get("content-disposition"), /infraops-audit-.*\.jsonl/);
    const lines = jsonl.text.trim().split("\n").map((line) => JSON.parse(line));
    assert.equal(lines.length, 1);
    assert.equal(lines[0].eventType, "role.permission.updated");
    assert.equal(lines[0].details.permission, "audit:read");
    assert.equal(lines[0].hash.length, 64);
    assert.ok(audits.some((entry) => entry.eventType === "audit.exported" && entry.actorId === adminId));

    const csv = await request("/api/audit/export?format=csv&limit=2", { cookie: adminCookie });
    assert.equal(csv.status, 200);
    assert.match(csv.headers.get("content-type"), /text\/csv/);
    assert.match(csv.text.split("\r\n")[0], /^createdAt,chainIndex,previousHash,hash,/);
    assert.equal(csv.text.trim().split("\r\n").length, 3);

    const verified = await request("/api/audit/verify", { cookie: adminCookie });
    assert.equal(verified.status, 200);
    assert.equal(JSON.parse(verified.text).valid, true);
    assert.ok(audits.some((entry) => entry.eventType === "audit.chain.verified"));

    const invalid = await request("/api/audit/export?eventType=bad%20type", { cookie: adminCookie });
    assert.equal(invalid.status, 400);

    const readerCookie = await login(reader.email);
    assert.equal((await request("/api/audit/export", { cookie: readerCookie })).status, 403);
    assert.equal((await request("/api/audit/verify", { cookie: readerCookie })).status, 403);

    audits[0].details = { ...audits[0].details, tampered: true };
    const broken = await request("/api/audit/verify", { cookie: adminCookie });
    const brokenBody = JSON.parse(broken.text);
    assert.equal(brokenBody.valid, false);
    assert.equal(brokenBody.reason, "hash_mismatch");
  } finally {
    server.close();
    await once(server, "close");
  }
});
