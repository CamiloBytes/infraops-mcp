import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";

const databaseUrl = process.env.TEST_DATABASE_URL;

test(
  "cola PostgreSQL: primitivas transaccionales conservan FIFO, lease y recuperación",
  { skip: databaseUrl ? false : "Define TEST_DATABASE_URL con las migraciones aplicadas" },
  async () => {
    Object.assign(process.env, {
      NODE_ENV: "test",
      PUBLIC_URL: "http://localhost:5173",
      DATABASE_URL: databaseUrl,
      SESSION_SECRET: randomBytes(32).toString("hex"),
      CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
    });

    const { PrismaInfrastructureRepository } = await import("../dist/models/prisma-infrastructure-repository.js");
    const { prisma } = await import("../dist/models/prisma.js");
    const { OperationQueue } = await import("../dist/operations/queue.js");

    const repository = new PrismaInfrastructureRepository();
    const unique = randomUUID();
    const user = await prisma.user.create({
      data: {
        provider: "local",
        subject: `queue-contract-${unique}@test.local`,
        email: `queue-contract-${unique}@test.local`,
        displayName: "Queue Contract",
        role: "operator",
      },
    });
    const server = await prisma.server.create({
      data: {
        name: "Queue Contract PG",
        host: "queue-contract.pg.test",
        os: "linux",
        connector: "ssh",
        port: 22,
        credentialCiphertext: "fixture-ciphertext",
      },
    });
    const base = new Date("2026-12-27T00:00:00.000Z");
    const makeOperation = (offsetMs) => prisma.operationRequest.create({
      data: {
        operationId: "linux.sysctl.set",
        serverId: server.id,
        requestedBy: user.id,
        approvedBy: user.id,
        status: "queued",
        attempts: 0,
        maxAttempts: 2,
        availableAt: new Date(base.getTime() + offsetMs),
        params: {},
        plan: {},
        justification: "Motivo de contrato de cola",
        ticket: "INC-PG",
      },
    });
    let first;
    let second;
    try {
      first = await makeOperation(0);
      second = await makeOperation(1_000);
      const queue = new OperationQueue(repository, async () => {}, {
        leaseTimeoutMs: 1_000,
        retryBackoffMs: 25,
        maxRetryBackoffMs: 100,
        recoveryIntervalMs: 0,
      });
      const claimedAt = new Date(base.getTime() + 5_000);

      const claimed = await queue.claimNext("pg-worker-1", claimedAt);
      assert.equal(claimed?.id, first.id);
      assert.equal(claimed.status, "running");
      assert.equal(claimed.attempts, 1);
      assert.equal(claimed.workerId, "pg-worker-1");
      assert.equal(claimed.lockedAt, claimedAt.toISOString());
      assert.equal(await queue.claimNext("pg-worker-2", claimedAt), null);

      assert.equal(await queue.extendLease(first.id, "pg-worker-2", claimedAt), false);
      const extendedAt = new Date(claimedAt.getTime() + 100);
      assert.equal(await queue.extendLease(first.id, "pg-worker-1", extendedAt), true);
      const stored = await prisma.operationRequest.findUnique({ where: { id: first.id } });
      assert.equal(stored?.lockedAt?.toISOString(), extendedAt.toISOString());

      await prisma.operationRequest.update({ where: { id: first.id }, data: { lockedAt: base } });
      const recoveredAt = new Date(base.getTime() + 10_000);
      const recovered = await queue.recoverIfDue(recoveredAt);
      assert.equal(recovered.length, 1);
      assert.equal(recovered[0].id, first.id);
      assert.equal(recovered[0].status, "queued");
      assert.equal(recovered[0].workerId, null);
      assert.equal(recovered[0].lastError, "Ejecución interrumpida; se reintentará");

      const next = await queue.claimNext("pg-worker-2", recoveredAt);
      assert.equal(next?.id, second.id);
    } finally {
      const ids = [first?.id, second?.id].filter(Boolean);
      if (ids.length) await prisma.operationRequest.deleteMany({ where: { id: { in: ids } } });
      await prisma.server.delete({ where: { id: server.id } });
      await prisma.user.delete({ where: { id: user.id } });
      await prisma.$disconnect();
    }
  },
);
