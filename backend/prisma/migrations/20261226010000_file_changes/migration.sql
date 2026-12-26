ALTER TABLE "servers" ADD COLUMN "file_roots" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

CREATE TYPE "FileChangeOperation" AS ENUM ('create_folder', 'create_shared_folder', 'set_permissions');
CREATE TYPE "FileChangeStatus" AS ENUM ('pending', 'approved', 'rejected', 'succeeded', 'failed');

CREATE TABLE "file_change_requests" (
  "id" UUID NOT NULL,
  "server_id" UUID NOT NULL,
  "operation" "FileChangeOperation" NOT NULL,
  "params" JSONB NOT NULL DEFAULT '{}',
  "requested_by" UUID NOT NULL,
  "approved_by" UUID,
  "status" "FileChangeStatus" NOT NULL DEFAULT 'pending',
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "finished_at" TIMESTAMPTZ(6),
  "result" TEXT,
  CONSTRAINT "file_change_requests_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "file_change_requests_status_created_at_idx" ON "file_change_requests"("status", "created_at");

ALTER TABLE "file_change_requests" ADD CONSTRAINT "file_change_requests_server_id_fkey"
  FOREIGN KEY ("server_id") REFERENCES "servers"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "file_change_requests" ADD CONSTRAINT "file_change_requests_requested_by_fkey"
  FOREIGN KEY ("requested_by") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "file_change_requests" ADD CONSTRAINT "file_change_requests_approved_by_fkey"
  FOREIGN KEY ("approved_by") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
