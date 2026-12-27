CREATE TYPE "OperationStatus" AS ENUM ('pending', 'approved', 'rejected', 'succeeded', 'failed', 'cancelled');

CREATE TABLE "operation_requests" (
  "id" UUID NOT NULL,
  "operation_id" TEXT NOT NULL,
  "server_id" UUID NOT NULL,
  "params" JSONB NOT NULL DEFAULT '{}',
  "plan" JSONB NOT NULL DEFAULT '{}',
  "requested_by" UUID NOT NULL,
  "approved_by" UUID,
  "status" "OperationStatus" NOT NULL DEFAULT 'pending',
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "finished_at" TIMESTAMPTZ(6),
  "result" TEXT,
  CONSTRAINT "operation_requests_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "operation_requests_status_created_at_idx" ON "operation_requests"("status", "created_at");

ALTER TABLE "operation_requests" ADD CONSTRAINT "operation_requests_server_id_fkey"
  FOREIGN KEY ("server_id") REFERENCES "servers"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "operation_requests" ADD CONSTRAINT "operation_requests_requested_by_fkey"
  FOREIGN KEY ("requested_by") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "operation_requests" ADD CONSTRAINT "operation_requests_approved_by_fkey"
  FOREIGN KEY ("approved_by") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
