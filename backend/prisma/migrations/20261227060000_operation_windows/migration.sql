CREATE TYPE "WindowKind" AS ENUM ('maintenance', 'freeze');

ALTER TABLE "operation_requests"
  ADD COLUMN "break_glass" BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE "operation_windows" (
  "id" UUID NOT NULL,
  "name" VARCHAR(120) NOT NULL,
  "kind" "WindowKind" NOT NULL,
  "server_id" UUID,
  "starts_at" TIMESTAMPTZ(6) NOT NULL,
  "ends_at" TIMESTAMPTZ(6) NOT NULL,
  "created_by" UUID,
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "operation_windows_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "operation_windows_range_check" CHECK ("ends_at" > "starts_at")
);

CREATE INDEX "operation_windows_kind_starts_at_ends_at_idx"
  ON "operation_windows"("kind", "starts_at", "ends_at");

CREATE INDEX "operation_windows_server_id_kind_starts_at_ends_at_idx"
  ON "operation_windows"("server_id", "kind", "starts_at", "ends_at");

ALTER TABLE "operation_windows" ADD CONSTRAINT "operation_windows_server_id_fkey"
  FOREIGN KEY ("server_id") REFERENCES "servers"("id") ON DELETE CASCADE ON UPDATE CASCADE;
