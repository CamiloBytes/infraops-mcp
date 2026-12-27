CREATE TABLE "role_permissions" (
  "role" "UserRole" NOT NULL,
  "overrides" JSONB NOT NULL DEFAULT '{}',
  "updated_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "role_permissions_pkey" PRIMARY KEY ("role")
);
