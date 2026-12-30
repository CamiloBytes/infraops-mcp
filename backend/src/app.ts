import express, { type RequestHandler } from "express";
import session from "express-session";
import connectPgSimple from "connect-pg-simple";
import { createYoga } from "graphql-yoga";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { config } from "./config.js";
import { PrismaCloudConnectionRepository, PrismaCloudRepository, infrastructureRepository, sessionPool } from "./models/index.js";
import { createSessionMiddleware, errorHandler, noStore, notFound, originCheck, rateLimit, requireAuthentication, securityHeaders } from "./middleware/index.js";
import { AuthenticationService, CloudConnectionService, CloudService, InfrastructureService } from "./services/index.js";
import { connectors } from "./connectors/index.js";
import { registerAuthController, registerAuditController, registerMcpController, registerOperationsController, registerSettingsController } from "./controllers/index.js";
import { createInfraGraphqlSchema } from "./graphql/schema.js";
import { graphqlUserContext } from "./graphql/context.js";
import type { ConnectorRegistry, InfrastructureRepository } from "./interfaces/index.js";
import type { OperationLedger } from "./operations/operation-ledger.js";
import { createCloudProviders } from "./cloud/index.js";
import { RealtimeHub } from "./realtime/hub.js";
import { instrumentCloudRepository, instrumentRepository } from "./realtime/audit.js";

const currentDirectory = path.dirname(fileURLToPath(import.meta.url));
// En desarrollo el frontend está en `<repo>/frontend/dist`; en el runtime instalado
// en `<instalacion>/frontend/dist`. Probamos candidatos y usamos el que tenga index.html.
const publicDirectoryCandidates = [
  path.resolve(currentDirectory, "../../frontend/dist"),
  path.resolve(currentDirectory, "../frontend/dist"),
  path.resolve(process.cwd(), "frontend/dist"),
  path.resolve(process.cwd(), "../frontend/dist"),
];
export const publicDirectory = publicDirectoryCandidates.find((candidate) => existsSync(path.join(candidate, "index.html")))
  ?? publicDirectoryCandidates[0]!;
const PgSession = connectPgSimple(session);

export { createSessionMiddleware };

async function checkPostgresReadiness() {
  await sessionPool.query("SELECT 1");
}

export function createApp({ repository, registry, sessionStore, cloudService, operationLedger, readinessCheck = checkPostgresReadiness, realtime }: {
  repository: InfrastructureRepository;
  registry: ConnectorRegistry;
  sessionStore: session.Store;
  cloudService?: CloudService;
  operationLedger?: OperationLedger;
  readinessCheck?: () => Promise<unknown>;
  realtime?: RealtimeHub;
}) {
  const app = express();
  const realtimeHub = realtime ?? new RealtimeHub();
  const dataRepository = instrumentRepository(repository, realtimeHub);
  const authentication = new AuthenticationService(dataRepository);
  const infrastructure = new InfrastructureService(dataRepository, registry, operationLedger, realtimeHub);
  app.locals.infrastructure = infrastructure;
  app.locals.realtime = realtimeHub;
  const providers = createCloudProviders();
  const connectionStore = new CloudConnectionService(new PrismaCloudConnectionRepository(), providers);
  const cloud = cloudService ?? new CloudService(
    instrumentCloudRepository(new PrismaCloudRepository(), realtimeHub),
    dataRepository,
    providers,
    connectionStore,
  );
  const graphQLSchema = createInfraGraphqlSchema(infrastructure, authentication, cloud);
  const yoga = createYoga({ schema: graphQLSchema, graphqlEndpoint: "/graphql", graphiql: false, context: () => ({ user: graphqlUserContext.getStore() }) });

  app.disable("x-powered-by");
  app.set("trust proxy", false);
  app.use(securityHeaders);
  app.use("/mcp", rateLimit(300, 60_000), express.json({ limit: "2mb" }));

  app.get("/readyz", noStore, async (_request, response) => {
    try {
      await readinessCheck();
    } catch {
      response.status(503).json({ status: "not_ready" });
      return;
    }
    response.status(200).json({ status: "ready" });
  });

  app.use(createSessionMiddleware(sessionStore));
  app.use(originCheck);

  app.get("/healthz", (_request, response) => response.json({ status: "ok" }));
  const bindGraphqlUser: RequestHandler = (request, _response, next) => graphqlUserContext.run(request.user, next);
  app.use("/graphql", rateLimit(240, 60_000), requireAuthentication(dataRepository), bindGraphqlUser, yoga);

  app.use(express.json({ limit: "64kb" }));
  app.use(express.urlencoded({ extended: false, limit: "16kb" }));
  const router = express.Router();
  registerAuthController(router, dataRepository, authentication);
  registerAuditController(router, dataRepository, infrastructure);
  registerOperationsController(router, dataRepository, infrastructure);
  registerMcpController(router, authentication, infrastructure, cloud);
  registerSettingsController(router, dataRepository, authentication, infrastructure);
  app.use(router);
  app.use(express.static(publicDirectory, { index: false, maxAge: config.env === "production" ? "1h" : 0 }));
  app.get(["/", "/login", "/servidores", "/servidores/:id", "/nube", "/aprobaciones", "/trabajos", "/usuarios", "/auditoria", "/configuracion", "/configuracion/:section", "/acceso-mcp"], noStore, (request, response, next) => {
    if (!request.accepts("html") || (typeof request.params.id === "string" && path.extname(request.params.id))) { next(); return; }
    // dotfiles: "allow" es necesario porque en Linux/las rutas por usuario pueden
    // incluir segmentos con punto (p. ej. ~/.local/opt/infraops). La ruta es fija y
    // calculada por el servidor, no proviene del usuario.
    response.sendFile(path.join(publicDirectory, "index.html"), { dotfiles: "allow" }, (error) => {
      if (error) next(error);
    });
  });

  app.use(notFound);
  app.use(errorHandler);
  return app;
}

export const defaultSessionStore = new PgSession({ pool: sessionPool, tableName: "user_sessions", createTableIfMissing: true });

export const app = createApp({
  repository: infrastructureRepository,
  registry: connectors,
  sessionStore: defaultSessionStore,
});
