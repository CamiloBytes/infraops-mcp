ALTER TABLE "audit_events" ADD COLUMN "chain_index" INTEGER;
ALTER TABLE "audit_events" ADD COLUMN "previous_hash" TEXT;
ALTER TABLE "audit_events" ADD COLUMN "hash" TEXT;

CREATE UNIQUE INDEX "audit_events_chain_index_key" ON "audit_events"("chain_index");
