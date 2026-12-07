CREATE TYPE "CloudProvider" AS ENUM ('aws', 'azure');
CREATE TYPE "CloudActionStatus" AS ENUM ('pending', 'executing', 'submitted', 'rejected', 'succeeded', 'failed', 'unknown');
CREATE TABLE "cloud_instances" (
  "id" UUID NOT NULL PRIMARY KEY,
  "connection_id" TEXT NOT NULL,
  "provider" "CloudProvider" NOT NULL,
  "scope_id" TEXT NOT NULL,
  "resource_id" TEXT NOT NULL,
  "name" TEXT NOT NULL,
  "region" TEXT NOT NULL,
  "state" TEXT NOT NULL,
  "os" TEXT NOT NULL,
  "synced_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX "cloud_instances_provider_scope_id_region_resource_id_key"
ON "cloud_instances"("provider", "scope_id", "region", "resource_id");
CREATE TABLE "cloud_action_requests" (
  "id" UUID NOT NULL PRIMARY KEY,
  "instance_id" UUID NOT NULL REFERENCES "cloud_instances"("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  "action" "ServiceAction" NOT NULL,
  "status" "CloudActionStatus" NOT NULL DEFAULT 'pending',
  "requested_by" UUID NOT NULL REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  "approved_by" UUID REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE,
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "approved_at" TIMESTAMPTZ(6),
  "finished_at" TIMESTAMPTZ(6),
  "result" TEXT
);
CREATE INDEX "cloud_action_requests_status_created_at_idx" ON "cloud_action_requests"("status", "created_at");
CREATE UNIQUE INDEX "cloud_one_active_action_per_instance" ON "cloud_action_requests"("instance_id")
WHERE "status" IN ('pending', 'executing', 'submitted', 'unknown');
