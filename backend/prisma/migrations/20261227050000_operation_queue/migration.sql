ALTER TABLE "operation_requests"
  ADD COLUMN "attempts" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN "max_attempts" INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN "available_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  ADD COLUMN "locked_at" TIMESTAMPTZ(6),
  ADD COLUMN "worker_id" VARCHAR(120),
  ADD COLUMN "last_error" TEXT;

DROP INDEX IF EXISTS "operation_requests_one_active_per_server_idx";

-- Las operaciones aprobadas en versiones previas pasan a la cola persistente.
UPDATE "operation_requests" SET "status" = 'queued' WHERE "status" = 'approved';

CREATE INDEX "operation_requests_status_available_at_created_at_idx"
  ON "operation_requests"("status", "available_at", "created_at");

-- Serializa la ejecución por servidor: como máximo una operación running por servidor.
CREATE UNIQUE INDEX "operation_requests_one_running_per_server_idx"
  ON "operation_requests"("server_id")
  WHERE "status" = 'running';
