CREATE TYPE "AuthProvider" AS ENUM ('local', 'oidc');
CREATE TYPE "UserRole" AS ENUM ('root', 'admin', 'operator', 'reader');
CREATE TYPE "OperatingSystem" AS ENUM ('linux', 'windows');
CREATE TYPE "ServerConnector" AS ENUM ('ssh', 'winrm');
CREATE TYPE "ServiceAction" AS ENUM ('start', 'stop', 'restart');
CREATE TYPE "ActionStatus" AS ENUM ('pending', 'approved', 'rejected', 'succeeded', 'failed');

CREATE TABLE "users" (
  "id" UUID NOT NULL,
  "provider" "AuthProvider" NOT NULL,
  "subject" TEXT NOT NULL,
  "email" TEXT NOT NULL,
  "display_name" TEXT NOT NULL,
  "role" "UserRole" NOT NULL DEFAULT 'reader',
  "password_hash" TEXT,
  "allowed_server_ids" UUID[],
  "permission_overrides" JSONB NOT NULL DEFAULT '{}',
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "users_pkey" PRIMARY KEY ("id")
);
CREATE TABLE "servers" (
  "id" UUID NOT NULL,
  "name" TEXT NOT NULL,
  "host" TEXT NOT NULL,
  "os" "OperatingSystem" NOT NULL,
  "connector" "ServerConnector" NOT NULL,
  "port" INTEGER NOT NULL,
  "credential_ciphertext" TEXT NOT NULL,
  "tags" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "servers_pkey" PRIMARY KEY ("id")
);
CREATE TABLE "action_requests" (
  "id" UUID NOT NULL,
  "server_id" UUID NOT NULL,
  "service_name" TEXT NOT NULL,
  "action" "ServiceAction" NOT NULL,
  "requested_by" UUID NOT NULL,
  "approved_by" UUID,
  "status" "ActionStatus" NOT NULL DEFAULT 'pending',
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "finished_at" TIMESTAMPTZ(6),
  "result" TEXT,
  CONSTRAINT "action_requests_pkey" PRIMARY KEY ("id")
);
CREATE TABLE "audit_events" (
  "id" UUID NOT NULL,
  "actor_id" UUID,
  "event_type" TEXT NOT NULL,
  "target_type" TEXT,
  "target_id" TEXT,
  "details" JSONB NOT NULL DEFAULT '{}',
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "audit_events_pkey" PRIMARY KEY ("id")
);
CREATE TABLE "api_tokens" (
  "id" UUID NOT NULL,
  "user_id" UUID NOT NULL,
  "token_hash" TEXT NOT NULL,
  "label" TEXT NOT NULL,
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "last_used_at" TIMESTAMPTZ(6),
  CONSTRAINT "api_tokens_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "users_email_key" ON "users"("email");
CREATE UNIQUE INDEX "users_provider_subject_key" ON "users"("provider", "subject");
CREATE INDEX "action_requests_status_created_at_idx" ON "action_requests"("status", "created_at");
CREATE INDEX "audit_events_created_at_idx" ON "audit_events"("created_at");
CREATE UNIQUE INDEX "api_tokens_token_hash_key" ON "api_tokens"("token_hash");

ALTER TABLE "action_requests" ADD CONSTRAINT "action_requests_server_id_fkey" FOREIGN KEY ("server_id") REFERENCES "servers"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "action_requests" ADD CONSTRAINT "action_requests_requested_by_fkey" FOREIGN KEY ("requested_by") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "action_requests" ADD CONSTRAINT "action_requests_approved_by_fkey" FOREIGN KEY ("approved_by") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_actor_id_fkey" FOREIGN KEY ("actor_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "api_tokens" ADD CONSTRAINT "api_tokens_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;
