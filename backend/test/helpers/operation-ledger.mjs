export function createInMemoryOperationLedger(operations) {
  return {
    async decide(id, actor, decision, options = {}) {
      const operation = operations.get(id);
      if (!operation || operation.status !== "pending" || operation.requestedBy === actor.id) return null;
      if (actor.allowedServerIds !== null && !actor.allowedServerIds.includes(operation.serverId)) return null;
      if (decision === "rejected") {
        operation.approvedBy = actor.id;
        operation.status = "rejected";
        operation.finishedAt = new Date().toISOString();
        operation.result = "Rechazada";
        return structuredClone(operation);
      }
      const approverIds = operation.approverIds ?? [];
      if (approverIds.includes(actor.id)) return null;
      const nextApprovers = [...approverIds, actor.id];
      operation.approverIds = nextApprovers;
      operation.approvalCount = nextApprovers.length;
      operation.approvedBy = actor.id;
      if (operation.approvalCount >= (operation.requiredApprovals ?? 1)) {
        operation.status = "queued";
        operation.attempts = 0;
        operation.maxAttempts = options.maxAttempts ?? 1;
        operation.availableAt = new Date().toISOString();
        operation.lastError = null;
        operation.lockedAt = null;
        operation.workerId = null;
      }
      return structuredClone(operation);
    },
    async cancel(id, actor, allowAnyRequester) {
      const operation = operations.get(id);
      if (!operation || (operation.status !== "pending" && operation.status !== "queued")) return null;
      if (!allowAnyRequester && operation.requestedBy !== actor.id) return null;
      if (actor.allowedServerIds !== null && !actor.allowedServerIds.includes(operation.serverId)) return null;
      operation.status = "cancelled";
      operation.result = "Cancelada";
      operation.finishedAt = new Date().toISOString();
      return structuredClone(operation);
    },
  };
}
