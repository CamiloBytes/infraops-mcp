CREATE TABLE "cloud_connections" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "profile_ciphertext" TEXT NOT NULL,
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
