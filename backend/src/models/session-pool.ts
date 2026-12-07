import { Pool } from "pg";
import { config } from "../config.js";

// express-session uses a PostgreSQL store; all application entities use Prisma.
export const sessionPool = new Pool({ connectionString: config.databaseUrl, max: 4, idleTimeoutMillis: 30_000 });
