ALTER TABLE "operation_requests"
  ADD COLUMN "required_approvals" INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN "approver_ids" UUID[] NOT NULL DEFAULT ARRAY[]::UUID[];
