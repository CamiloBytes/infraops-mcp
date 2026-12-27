export interface OperationQueueProcessor {
  processNextQueuedOperation(workerId: string, now?: Date): Promise<boolean>;
}

export interface OperationWorkerOptions {
  workerId: string;
  concurrency: number;
  pollIntervalMs: number;
}

function errorMessage(error: unknown): string {
  const detail = error instanceof Error ? error.message : String(error);
  return detail.slice(0, 300);
}

export class OperationWorker {
  private stopping = false;
  private readonly waiters = new Map<() => void, NodeJS.Timeout>();
  private loops: Promise<void>[] = [];

  constructor(
    private readonly processor: OperationQueueProcessor,
    private readonly options: OperationWorkerOptions,
  ) {}

  start(): void {
    if (this.loops.length) return;
    this.stopping = false;
    const concurrency = Math.max(1, Math.min(32, Math.trunc(this.options.concurrency) || 1));
    for (let slot = 0; slot < concurrency; slot += 1) {
      this.loops.push(this.runLoop(`${this.options.workerId}:${slot}`));
    }
  }

  async stop(timeoutMs = 10_000): Promise<void> {
    this.stopping = true;
    for (const [wake, timer] of this.waiters) {
      clearTimeout(timer);
      wake();
    }
    this.waiters.clear();
    const active = this.loops.splice(0);
    if (!active.length) return;
    await Promise.race([
      Promise.allSettled(active).then(() => undefined),
      new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, Math.max(1, timeoutMs));
        timer.unref?.();
      }),
    ]);
  }

  private async runLoop(workerId: string): Promise<void> {
    while (!this.stopping) {
      try {
        const processed = await this.processor.processNextQueuedOperation(workerId);
        if (this.stopping) break;
        if (!processed) await this.wait(this.options.pollIntervalMs);
      } catch (error) {
        if (this.stopping) break;
        console.error(`Fallo en el worker de operaciones (${workerId}): ${errorMessage(error)}`);
        await this.wait(Math.min(5_000, Math.max(this.options.pollIntervalMs * 2, 500)));
      }
    }
  }

  private wait(ms: number): Promise<void> {
    return new Promise((resolve) => {
      if (this.stopping) {
        resolve();
        return;
      }
      const wake = () => resolve();
      const timer = setTimeout(() => {
        this.waiters.delete(wake);
        resolve();
      }, Math.max(1, ms));
      timer.unref?.();
      this.waiters.set(wake, timer);
    });
  }
}
