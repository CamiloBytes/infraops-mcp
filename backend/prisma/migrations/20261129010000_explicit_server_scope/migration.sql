BEGIN;

ALTER TABLE "users" ADD COLUMN "all_servers_allowed" BOOLEAN;

UPDATE "users" SET "all_servers_allowed" = ("allowed_server_ids" IS NULL);
UPDATE "users" SET "allowed_server_ids" = ARRAY[]::UUID[] WHERE "allowed_server_ids" IS NULL;

ALTER TABLE "users"
  ALTER COLUMN "all_servers_allowed" SET DEFAULT TRUE,
  ALTER COLUMN "all_servers_allowed" SET NOT NULL,
  ALTER COLUMN "allowed_server_ids" SET DEFAULT ARRAY[]::UUID[],
  ALTER COLUMN "allowed_server_ids" SET NOT NULL;

COMMIT;
