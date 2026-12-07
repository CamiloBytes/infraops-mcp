import { z } from "zod";

const base = { id: z.string().regex(/^[a-z0-9-]{1,50}$/), name: z.string().min(1).max(100) };
const aws = z.object({
  ...base, provider: z.literal("aws"), accountId: z.string().regex(/^\d{12}$/),
  regions: z.array(z.string().regex(/^[a-z]{2}(?:-[a-z]+)+-\d$/)).min(1).max(30),
  profile: z.string().min(1).optional(),
  credentials: z.object({
    accessKeyId: z.string().trim().min(1).max(256),
    secretAccessKey: z.string().min(1).max(4096),
    sessionToken: z.string().min(1).max(16384).optional(),
  }).optional(),
});
const azure = z.object({
  ...base, provider: z.literal("azure"), subscriptionId: z.uuid(),
  regions: z.array(z.string().regex(/^[a-z0-9]+$/)).min(1).max(30),
  credentialMode: z.enum(["managed", "workload", "environment", "secret", "cli"]),
  clientId: z.uuid().optional(), tenantId: z.uuid().optional(),
  clientSecretEnv: z.string().regex(/^[A-Z][A-Z0-9_]*$/).optional(),
  clientSecret: z.string().min(1).max(4096).optional(),
});
export type CloudProfile = z.infer<typeof aws> | z.infer<typeof azure>;

export function parseCloudProfiles(value = process.env.INFRAOPS_CLOUD_CONNECTIONS ?? "[]"): CloudProfile[] {
  let raw: unknown;
  try { raw = JSON.parse(value); }
  catch { throw new Error("INFRAOPS_CLOUD_CONNECTIONS debe ser un array JSON válido"); }
  const parsed = z.array(z.discriminatedUnion("provider", [aws, azure])).max(30).safeParse(raw);
  if (!parsed.success) throw new Error("Revisa los perfiles de INFRAOPS_CLOUD_CONNECTIONS en la guía de nube");
  if (new Set(parsed.data.map((profile) => profile.id)).size !== parsed.data.length) {
    throw new Error("Los identificadores de conexión cloud deben ser únicos");
  }
  for (const profile of parsed.data) {
    if (profile.provider !== "azure") continue;
    if (profile.credentialMode === "cli" && process.env.NODE_ENV === "production") {
      throw new Error("La identidad Azure CLI se admite en desarrollo y pruebas");
    }
    if (profile.credentialMode === "environment" && (!profile.tenantId || !profile.clientId || !profile.clientSecretEnv)) {
      throw new Error("La identidad Azure environment requiere tenantId, clientId y clientSecretEnv");
    }
    if (profile.credentialMode === "secret" && (!profile.tenantId || !profile.clientId || !profile.clientSecret)) {
      throw new Error("La identidad Azure requiere tenantId, clientId y secreto de aplicación");
    }
  }
  return parsed.data;
}
