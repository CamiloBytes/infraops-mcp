import express, { type ErrorRequestHandler, type RequestHandler } from "express";
import session from "express-session";
import connectPgSimple from "connect-pg-simple";
import { createYoga } from "graphql-yoga";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { config } from "./config.js";
import { infrastructureRepository } from "./models/prisma-infrastructure-repository.js";
import { sessionPool } from "./models/session-pool.js";
import { AuthenticationService } from "./services/authentication-service.js";
import { InfrastructureService } from "./services/infrastructure-service.js";
import { connectors } from "./connectors/index.js";
import { registerAuthController } from "./controllers/auth-controller.js";
import { registerMcpController } from "./controllers/mcp-controller.js";
import { createInfraGraphqlSchema } from "./graphql/schema.js";
import { graphqlUserContext } from "./graphql/context.js";
import { rateLimit } from "./middleware/rate-limit.js";
import { requireAuthentication } from "./middleware/authentication.js";
import type { InfrastructureRepository } from "./interfaces/infrastructure-repository.js";
import type { ConnectorRegistry } from "./interfaces/server-connector.js";
import { PrismaCloudRepository } from "./models/prisma-cloud-repository.js";
import { createCloudProviders } from "./cloud/index.js";
import { CloudService } from "./services/cloud-service.js";
import { CloudConnectionService } from "./services/cloud-connection-service.js";
import { PrismaCloudConnectionRepository } from "./models/prisma-cloud-connection-repository.js";

const currentDirectory = path.dirname(fileURLToPath(import.meta.url));
const publicDirectory = path.resolve(currentDirectory, "../../frontend/dist");
const PgSession = connectPgSimple(session);

export function createSessionMiddleware(sessionStore: session.Store) {
  return session({
    name: "infraops.sid",
    secret: config.sessionSecret,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, secure: config.isHttps, sameSite: "lax", maxAge: 8 * 60 * 60 * 1000, path: "/" },
  });
}

export function createApp({ repository, registry, sessionStore, cloudService }: {
  repository: InfrastructureRepository;
  registry: ConnectorRegistry;
  sessionStore: session.Store;
  cloudService?: CloudService;
}) {
  const app = express();
  const authentication = new AuthenticationService(repository);
  const infrastructure = new InfrastructureService(repository, registry);
  const providers = createCloudProviders();
  const connectionStore = new CloudConnectionService(new PrismaCloudConnectionRepository(), providers);
  const cloud = cloudService ?? new CloudService(new PrismaCloudRepository(), repository, providers, connectionStore);
  const graphQLSchema = createInfraGraphqlSchema(repository, infrastructure, authentication, cloud);
  const yoga = createYoga({ schema: graphQLSchema, graphqlEndpoint: "/graphql", graphiql: false, context: () => ({ user: graphqlUserContext.getStore() }) });

  app.disable("x-powered-by");
  app.set("trust proxy", false);
  app.use((request, response, next) => {
    if (/^\/(?:api|auth|mcp|graphql)(?:\/|$)/i.test(request.path)) {
      response.setHeader("Cache-Control", "no-store");
    }
    if (config.isHttps) response.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    response.setHeader("X-Content-Type-Options", "nosniff");
    response.setHeader("Referrer-Policy", "no-referrer");
    response.setHeader("X-Frame-Options", "DENY");
    const terminalOrigin = new URL(config.publicUrl);
    terminalOrigin.protocol = terminalOrigin.protocol === "https:" ? "wss:" : "ws:";
    response.setHeader("Content-Security-Policy", `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ${terminalOrigin.origin}; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`);
    next();
  });
  app.use("/mcp", rateLimit(300, 60_000), express.json({ limit: "2mb" }));

  app.use(createSessionMiddleware(sessionStore));

  app.use((request, response, next) => {
    const mutating = ["POST", "PUT", "PATCH", "DELETE"].includes(request.method);
    if (/^\/graphql(?:\/|$)/i.test(request.path) && request.header("authorization")) {
      response.status(401).json({ error: "GraphQL requiere una sesión del panel" });
      return;
    }
    if (!mutating || request.path === "/mcp") { next(); return; }
    const origin = request.get("origin");
    if (!origin || origin !== new URL(config.publicUrl).origin) {
      response.status(403).json({ error: "Origen de solicitud no permitido" }); return;
    }
    next();
  });

  app.get("/healthz", (_request, response) => response.json({ status: "ok" }));
  const bindGraphqlUser: RequestHandler = (request, _response, next) => graphqlUserContext.run(request.user, next);
  app.use("/graphql", rateLimit(240, 60_000), requireAuthentication(repository), bindGraphqlUser, yoga);

  app.use(express.json({ limit: "64kb" }));
  app.use(express.urlencoded({ extended: false, limit: "16kb" }));
  const router = express.Router();
  registerAuthController(router, repository, authentication);
  registerMcpController(router, repository, authentication, infrastructure, cloud);
  app.use(router);
  app.use(express.static(publicDirectory, { index: false, maxAge: config.env === "production" ? "1h" : 0 }));
  app.get(["/", "/login", "/servidores", "/servidores/:id", "/nube", "/aprobaciones", "/usuarios", "/auditoria", "/acceso-mcp"], (request, response, next) => {
    if (!request.accepts("html") || (typeof request.params.id === "string" && path.extname(request.params.id))) { next(); return; }
    response.setHeader("Cache-Control", "no-store");
    response.sendFile(path.join(publicDirectory, "index.html"), (error) => {
      if (error) next(error);
    });
  });

  app.use((_request, response) => response.status(404).json({ error: "Ruta no encontrada" }));
  const errorHandler: ErrorRequestHandler = (error, _request, response, _next) => {
    if (error instanceof z.ZodError) { response.status(400).json({ error: "Datos no válidos", issues: error.issues }); return; }
    response.status(500).json({ error: "Error interno. Revisa la configuración y conectividad del servicio." });
  };
  app.use(errorHandler);
  return app;
}

export const defaultSessionStore = new PgSession({ pool: sessionPool, tableName: "user_sessions", createTableIfMissing: true });

export const app = createApp({
  repository: infrastructureRepository,
  registry: connectors,
  sessionStore: defaultSessionStore,
});
