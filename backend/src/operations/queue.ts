import type { OperationRequest, OperationStatus } from "../types/domain.js";

export interface OperationQueueRecord extends OperationRequest {
  workerId: string | null;
  lockedAt: string | null;
}

export type OperationAuditDetails = Record<string, string | number | boolean | null>;

export type OperationExecutionOutcome =
  | { status: "succeeded"; result: string; audit: OperationAuditDetails }
  | { status: "failed"; result: string; audit: OperationAuditDetails; retryable: boolean; errorSummary: string };

export interface OperationQueueWhere {
  id: string;
  status?: OperationStatus;
  workerId?: string | null;
  lockedAt?: Date | null;
}

export interface OperationQueueData {
  status?: OperationStatus;
  workerId?: string | null;
  lockedAt?: Date | null;
  availableAt?: Date;
  attempts?: number;
  lastError?: string | null;
  result?: string | null;
  finishedAt?: Date | null;
}

export interface OperationQueueTransaction {
  findClaimCandidates(now: Date, limit: number): Promise<OperationQueueRecord[]>;
  tryLockServer(serverId: string): Promise<boolean>;
  hasRunningOperation(serverId: string): Promise<boolean>;
  updateOperation(where: OperationQueueWhere, data: OperationQueueData): Promise<OperationQueueRecord | null>;
  findStaleRunning(cutoff: Date, limit: number): Promise<OperationQueueRecord[]>;
}

export interface OperationQueueStorage {
  transaction<T>(work: (tx: OperationQueueTransaction) => Promise<T>): Promise<T>;
  claimTransaction(work: (tx: OperationQueueTransaction) => Promise<OperationQueueRecord | null>): Promise<OperationQueueRecord | null>;
}

export type OperationQueueAudit = (
  actorId: string | null,
  eventType: string,
  operationId: string,
  details: OperationAuditDetails,
) => Promise<void>;

export interface OperationQueueOptions {
  leaseTimeoutMs: number;
  retryBackoffMs: number;
  maxRetryBackoffMs: number;
  recoveryIntervalMs?: number;
  heartbeatIntervalMs?: number;
  claimCandidateLimit?: number;
  staleRecoveryLimit?: number;
}

export const STALE_RETRY_ERROR = "Ejecución interrumpida; se reintentará";
export const STALE_EXHAUSTED_ERROR = "Ejecución interrumpida; reintentos agotados";
export const STALE_EXHAUSTED_RESULT_ERROR = "Ejecución interrumpida antes de confirmar";
export const WORKER_UNEXPECTED_ERROR = "Fallo inesperado del worker";
const LAST_ERROR_MAX_LENGTH = 500;

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function truncateError(message: string): string {
  return message.slice(0, LAST_ERROR_MAX_LENGTH);
}

/**
 * Module dueño de las invariantes de cola y lease:
 * - reclamo FIFO con bloqueo por servidor y una sola operación `running` por servidor;
 * - heartbeat y expiración de lease;
 * - reprogramación con backoff y agotamiento de intentos;
 * - transiciones `queued -> running -> queued/failed/succeeded` y auditoría asociada.
 *
 * La persistencia solo provee primitivas transaccionales (`findClaimCandidates`,
 * `tryLockServer`, `hasRunningOperation`, `updateOperation`, `findStaleRunning`).
 */
export class OperationQueue {
  private lastRecoveryAt = Number.NEGATIVE_INFINITY;

  constructor(
    private readonly storage: OperationQueueStorage,
    private readonly audit: OperationQueueAudit,
    private readonly options: OperationQueueOptions,
  ) {}

  async processNext(
    workerId: string,
    execute: (operation: OperationQueueRecord) => Promise<OperationExecutionOutcome>,
    now = new Date(),
  ): Promise<boolean> {
    await this.recoverIfDue(now);
    const operation = await this.claimNext(workerId, now);
    if (!operation) return false;

    const heartbeatMs = this.options.heartbeatIntervalMs
      ?? Math.max(1_000, Math.floor(this.options.leaseTimeoutMs / 3));
    const heartbeat = setInterval(() => {
      void this.extendLease(operation.id, workerId).catch(() => false);
    }, heartbeatMs);
    heartbeat.unref?.();

    let outcome: OperationExecutionOutcome;
    try {
      outcome = await execute(operation);
    } catch (error) {
      const detail = errorMessage(error);
      return this.handleUnexpectedFailure(operation, workerId, now, detail);
    } finally {
      clearInterval(heartbeat);
    }
    return this.complete(operation, workerId, outcome, now);
  }

  async claimNext(workerId: string, now = new Date()): Promise<OperationQueueRecord | null> {
    const limit = this.options.claimCandidateLimit ?? 25;
    return this.storage.claimTransaction(async (tx) => {
      const candidates = await tx.findClaimCandidates(now, limit);
      for (const candidate of candidates) {
        const locked = await tx.tryLockServer(candidate.serverId);
        if (!locked) continue;
        if (await tx.hasRunningOperation(candidate.serverId)) continue;
        const claimed = await tx.updateOperation(
          { id: candidate.id, status: "queued" },
          {
            status: "running",
            workerId,
            lockedAt: now,
            attempts: candidate.attempts + 1,
            lastError: null,
          },
        );
        if (claimed) return claimed;
      }
      return null;
    });
  }

  async extendLease(id: string, workerId: string, now = new Date()): Promise<boolean> {
    const updated = await this.storage.transaction((tx) => tx.updateOperation(
      { id, status: "running", workerId },
      { lockedAt: now },
    ));
    return updated !== null;
  }

  async recoverIfDue(now = new Date()): Promise<OperationQueueRecord[]> {
    const recoveryIntervalMs = this.options.recoveryIntervalMs ?? Math.min(this.options.leaseTimeoutMs, 5_000);
    if (now.getTime() - this.lastRecoveryAt < recoveryIntervalMs) return [];
    this.lastRecoveryAt = now.getTime();
    const cutoff = new Date(now.getTime() - this.options.leaseTimeoutMs);
    const recovered = await this.storage.transaction(async (tx) => {
      const stale = await tx.findStaleRunning(cutoff, this.options.staleRecoveryLimit ?? 100);
      const updatedOperations: OperationQueueRecord[] = [];
      for (const operation of stale) {
        const exhausted = operation.attempts >= operation.maxAttempts;
        const updated = await tx.updateOperation(
          {
            id: operation.id,
            status: "running",
            workerId: operation.workerId,
            lockedAt: operation.lockedAt ? new Date(operation.lockedAt) : null,
          },
          exhausted
            ? {
              status: "failed",
              finishedAt: now,
              lockedAt: null,
              lastError: STALE_EXHAUSTED_ERROR,
              result: JSON.stringify({
                operationId: operation.operationId,
                error: STALE_EXHAUSTED_RESULT_ERROR,
                attempts: operation.attempts,
              }),
            }
            : {
              status: "queued",
              availableAt: now,
              lockedAt: null,
              workerId: null,
              lastError: STALE_RETRY_ERROR,
            },
        );
        if (updated) updatedOperations.push(updated);
      }
      return updatedOperations;
    });
    for (const operation of recovered) {
      await this.audit(
        operation.approvedBy ?? null,
        operation.status === "failed" ? "operation.failed" : "operation.retry.scheduled",
        operation.id,
        {
          operationId: operation.operationId,
          serverId: operation.serverId,
          attempts: operation.attempts,
          reason: "lease_expired",
          ...(operation.status === "failed" ? { rollback: "unknown" } : {}),
        },
      );
    }
    return recovered;
  }

  private async handleUnexpectedFailure(
    operation: OperationQueueRecord,
    workerId: string,
    now: Date,
    detail: string,
  ): Promise<boolean> {
    console.error(`Fallo inesperado en operación (${operation.operationId}) [${operation.id.slice(0, 8)}]: ${detail.slice(0, 300)}`);
    const errorSummary = WORKER_UNEXPECTED_ERROR;
    if (operation.attempts < operation.maxAttempts) {
      const nextAttemptAt = new Date(now.getTime() + this.options.retryBackoffMs);
      const requeued = await this.requeue(operation, workerId, nextAttemptAt, errorSummary);
      if (requeued) {
        await this.audit(operation.approvedBy ?? null, "operation.retry.scheduled", operation.id, {
          operationId: operation.operationId,
          serverId: operation.serverId,
          attempts: operation.attempts,
          maxAttempts: operation.maxAttempts,
          nextAttemptAt: nextAttemptAt.toISOString(),
          reason: "worker_error",
        });
      }
      return requeued;
    }
    const finished = await this.finish(
      operation,
      workerId,
      "failed",
      JSON.stringify({ operationId: operation.operationId, error: errorSummary }),
      errorSummary,
      now,
    );
    if (finished) {
      await this.audit(operation.approvedBy ?? null, "operation.failed", operation.id, {
        operationId: operation.operationId,
        serverId: operation.serverId,
        rollback: "not_attempted",
      });
    }
    return finished;
  }

  private async complete(
    operation: OperationQueueRecord,
    workerId: string,
    outcome: OperationExecutionOutcome,
    now: Date,
  ): Promise<boolean> {
    if (outcome.status === "succeeded") {
      const finished = await this.finish(operation, workerId, "succeeded", outcome.result, null, now);
      if (finished) {
        await this.audit(operation.approvedBy ?? null, "operation.succeeded", operation.id, outcome.audit);
      }
      return finished;
    }
    if (outcome.retryable && operation.attempts < operation.maxAttempts) {
      const delay = Math.min(
        this.options.retryBackoffMs * 2 ** Math.max(0, operation.attempts - 1),
        this.options.maxRetryBackoffMs,
      );
      const nextAttemptAt = new Date(now.getTime() + delay);
      const requeued = await this.requeue(operation, workerId, nextAttemptAt, outcome.errorSummary);
      if (requeued) {
        await this.audit(operation.approvedBy ?? null, "operation.retry.scheduled", operation.id, {
          operationId: operation.operationId,
          serverId: operation.serverId,
          attempts: operation.attempts,
          maxAttempts: operation.maxAttempts,
          nextAttemptAt: nextAttemptAt.toISOString(),
        });
      }
      return requeued;
    }
    const finished = await this.finish(operation, workerId, "failed", outcome.result, outcome.errorSummary, now);
    if (finished) {
      await this.audit(operation.approvedBy ?? null, "operation.failed", operation.id, outcome.audit);
    }
    return finished;
  }

  private async requeue(
    operation: OperationQueueRecord,
    workerId: string,
    availableAt: Date,
    error: string,
  ): Promise<boolean> {
    const updated = await this.storage.transaction((tx) => tx.updateOperation(
      { id: operation.id, status: "running", workerId },
      {
        status: "queued",
        availableAt,
        lockedAt: null,
        workerId: null,
        lastError: truncateError(error),
      },
    ));
    return updated !== null;
  }

  private async finish(
    operation: OperationQueueRecord,
    workerId: string,
    status: Extract<OperationStatus, "succeeded" | "failed">,
    result: string,
    lastError: string | null,
    now: Date,
  ): Promise<boolean> {
    const updated = await this.storage.transaction((tx) => tx.updateOperation(
      { id: operation.id, status: "running", workerId },
      {
        status,
        result,
        finishedAt: now,
        lockedAt: null,
        ...(lastError === null ? { lastError: null } : { lastError: truncateError(lastError) }),
      },
    ));
    return updated !== null;
  }
}
