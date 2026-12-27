/**
 * Storage fake para probar el module de cola contra primitivas transaccionales.
 * No implementa reglas de cola: solo lee/actualiza registros con condiciones.
 */
export function createOperationQueueStorage(operations, options = {}) {
  let queue = Promise.resolve();
  const tryLockServer = options.tryLockServer ?? (() => true);

  function clone(operation) {
    return operation ? structuredClone(operation) : null;
  }

  function matches(operation, where) {
    if (!operation || operation.id !== where.id) return false;
    if (where.status !== undefined && operation.status !== where.status) return false;
    if ("workerId" in where && (operation.workerId ?? null) !== (where.workerId ?? null)) return false;
    if ("lockedAt" in where) {
      const expected = where.lockedAt === null ? null : new Date(where.lockedAt).getTime();
      const actual = operation.lockedAt === null || operation.lockedAt === undefined ? null : new Date(operation.lockedAt).getTime();
      if (expected !== actual) return false;
    }
    return true;
  }

  function applyData(operation, data) {
    if ("status" in data) operation.status = data.status;
    if ("workerId" in data) operation.workerId = data.workerId;
    if ("lockedAt" in data) operation.lockedAt = data.lockedAt === null ? null : data.lockedAt.toISOString();
    if ("availableAt" in data) operation.availableAt = data.availableAt.toISOString();
    if ("attempts" in data) operation.attempts = data.attempts;
    if ("lastError" in data) operation.lastError = data.lastError;
    if ("result" in data) operation.result = data.result;
    if ("finishedAt" in data) operation.finishedAt = data.finishedAt === null ? null : data.finishedAt.toISOString();
  }

  const transaction = {
    async findClaimCandidates(now, limit) {
      return [...operations.values()]
        .filter((operation) => operation.status === "queued" && new Date(operation.availableAt).getTime() <= now.getTime())
        .sort((left, right) => new Date(left.availableAt).getTime() - new Date(right.availableAt).getTime()
          || new Date(left.createdAt).getTime() - new Date(right.createdAt).getTime())
        .slice(0, limit)
        .map(clone);
    },
    async tryLockServer(serverId) {
      return Boolean(tryLockServer(serverId));
    },
    async hasRunningOperation(serverId) {
      return [...operations.values()].some((operation) => operation.status === "running" && operation.serverId === serverId);
    },
    async updateOperation(where, data) {
      const operation = [...operations.values()].find((candidate) => matches(candidate, where));
      if (!operation) return null;
      applyData(operation, data);
      return clone(operation);
    },
    async findStaleRunning(cutoff, limit) {
      return [...operations.values()]
        .filter((operation) => operation.status === "running"
          && operation.lockedAt !== null
          && operation.lockedAt !== undefined
          && new Date(operation.lockedAt).getTime() < cutoff.getTime())
        .sort((left, right) => new Date(left.lockedAt).getTime() - new Date(right.lockedAt).getTime())
        .slice(0, limit)
        .map(clone);
    },
  };

  function runTransaction(work) {
    const run = async () => {
      const snapshot = new Map([...operations.entries()].map(([id, operation]) => [id, structuredClone(operation)]));
      try {
        return await work(transaction);
      } catch (error) {
        operations.clear();
        for (const [id, operation] of snapshot) operations.set(id, operation);
        throw error;
      }
    };
    const next = queue.then(run, run);
    queue = next.then(() => undefined, () => undefined);
    return next;
  }

  return {
    transaction: runTransaction,
    claimTransaction: runTransaction,
  };
}

export function attachOperationQueueStorage(repository, operations, options) {
  return Object.assign(repository, createOperationQueueStorage(operations, options));
}
