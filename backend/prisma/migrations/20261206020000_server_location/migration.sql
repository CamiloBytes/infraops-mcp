CREATE TYPE "ServerLocation" AS ENUM ('on_premise', 'aws', 'azure');
ALTER TABLE "servers" ADD COLUMN "location" "ServerLocation" NOT NULL DEFAULT 'on_premise';
