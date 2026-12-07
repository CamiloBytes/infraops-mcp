import { config as loadEnv } from "dotenv";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

export const workspaceRoot = fileURLToPath(new URL("../../", import.meta.url));
const explicitFile = process.env.INFRAOPS_ENV_FILE;
const result = loadEnv({ path: resolve(workspaceRoot, explicitFile || ".env"), quiet: true });
if (explicitFile && result.error) throw new Error("No se pudo leer el archivo INFRAOPS_ENV_FILE indicado.");
