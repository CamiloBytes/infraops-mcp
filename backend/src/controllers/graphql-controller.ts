import { GraphQLError } from "graphql";
import type { AuditEntry, InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import type { AuthenticationService } from "../services/authentication-service.js";
import { AccessError, ConnectorError, InfrastructureService, MissingEntityError, ValidationError } from "../services/infrastructure-service.js";
import { can } from "../services/authorization-service.js";
import { graphqlUserContext } from "../graphql/context.js";
import type { Role, ServerRegistrationInput, ServiceAction, User } from "../types/domain.js";
import { z } from "zod";

export function currentUser() {
  const user = graphqlUserContext.getStore();
  if (!user) throw new GraphQLError("Inicia sesión para continuar", { extensions: { code: "UNAUTHENTICATED" } });
  return user;
}

function asGraphqlError(error: unknown): never {
  if (error instanceof AccessError) throw new GraphQLError(error.message, { extensions: { code: "FORBIDDEN" } });
  if (error instanceof MissingEntityError) throw new GraphQLError(error.message, { extensions: { code: "NOT_FOUND" } });
  if (error instanceof ValidationError) throw new GraphQLError(error.message, { extensions: { code: "BAD_USER_INPUT" } });
  if (error instanceof ConnectorError) throw new GraphQLError(error.message, { extensions: { code: "CONNECTOR_UNAVAILABLE" } });
  throw error;
}

export function guardResolver<Args extends unknown[], Output>(resolver: (...args: Args) => Output) {
  return async (...args: Args): Promise<Awaited<Output>> => {
    try { return await resolver(...args); }
    catch (error) { return asGraphqlError(error); }
  };
}

export function createGraphqlResolvers(repository: InfrastructureRepository, infrastructure: InfrastructureService, authentication: AuthenticationService) {
  return {
    Query: {
      me: () => graphqlUserContext.getStore() ?? null,
      servers: guardResolver(() => infrastructure.listServers(currentUser())),
      serverHealth: guardResolver((_root: unknown, args: { id: string }) => infrastructure.serverHealth(currentUser(), args.id)),
      checkServerConnection: guardResolver((_root: unknown, args: { serverId: string }) => infrastructure.checkServerConnection(currentUser(), args.serverId)),
      services: guardResolver((_root: unknown, args: { serverId: string }) => infrastructure.listServices(currentUser(), args.serverId)),
      actions: guardResolver(() => repository.listActions(currentUser())),
      action: guardResolver((_root: unknown, args: { id: string }) => repository.getAction(args.id, currentUser())),
      users: guardResolver(async () => {
        if (!can(currentUser(), "users:read")) throw new AccessError("No tienes permiso para ver usuarios");
        return repository.listUsers();
      }),
      audit: guardResolver(async (_root: unknown, args: { limit?: number }) => {
        if (!can(currentUser(), "audit:read")) throw new AccessError("No tienes permiso para consultar la auditoría");
        return repository.listAudit(Math.min(Math.max(args.limit ?? 100, 1), 200));
      }),
      apiTokens: guardResolver(() => repository.listApiTokens(currentUser().id)),
    },
    Mutation: {
      createServer: guardResolver(async (_root: unknown, args: { input: ServerRegistrationInput }) => {
        const server = await infrastructure.registerServer(currentUser(), args.input);
        await repository.addAudit(currentUser().id, "server.created", "server", server.id, { name: server.name, host: server.host, os: server.os });
        return server;
      }),
      updateServer: guardResolver(async (_root: unknown, args: { id: string; input: ServerRegistrationInput }) => {
        const server = await infrastructure.updateServer(currentUser(), args.id, args.input);
        if (!server) throw new MissingEntityError("Servidor no encontrado");
        await repository.addAudit(currentUser().id, "server.updated", "server", server.id, { name: server.name, host: server.host });
        return server;
      }),
      deleteServer: guardResolver(async (_root: unknown, args: { id: string }) => {
        const removed = await infrastructure.deleteServer(currentUser(), args.id);
        if (removed) await repository.addAudit(currentUser().id, "server.deleted", "server", args.id);
        return removed;
      }),
      requestServiceAction: guardResolver(async (_root: unknown, args: { serverId: string; serviceName: string; action: ServiceAction }) => {
        const action = await infrastructure.requestServiceAction(currentUser(), args.serverId, args.serviceName, args.action);
        await repository.addAudit(currentUser().id, "action.requested", "action", action.id, { serverId: args.serverId, serviceName: args.serviceName, action: args.action });
        return action;
      }),
      approveAction: guardResolver(async (_root: unknown, args: { id: string }) => {
        const action = await infrastructure.approveAction(currentUser(), args.id);
        await repository.addAudit(currentUser().id, "action.approved", "action", args.id, { status: action?.status ?? null });
        return action;
      }),
      rejectAction: guardResolver(async (_root: unknown, args: { id: string }) => {
        const action = await infrastructure.rejectAction(currentUser(), args.id);
        await repository.addAudit(currentUser().id, "action.rejected", "action", args.id);
        return action;
      }),
      updateUserPolicy: guardResolver(async (_root: unknown, args: { id: string; role: Role; allowedServerIds?: string[] | null; permissionOverridesJson: string }) => {
        const actor = currentUser();
        if (!can(actor, "users:write")) throw new AccessError("No tienes permiso para cambiar roles");
        const scope = args.allowedServerIds ?? null;
        if (!z.uuid().safeParse(args.id).success || scope?.some((id) => !z.uuid().safeParse(id).success)) {
          throw new ValidationError("Identificador de usuario o servidor no válido");
        }
        let overrides: Record<string, boolean>;
        try {
          const value = JSON.parse(args.permissionOverridesJson || "{}");
          if (!value || typeof value !== "object" || Array.isArray(value) || Object.values(value).some((entry) => typeof entry !== "boolean")) throw new Error();
          overrides = value;
        } catch { throw new ValidationError("Las excepciones deben ser un objeto JSON de permisos booleanos"); }
        const target = await repository.getUserById(args.id);
        if (!target) throw new MissingEntityError("Usuario no encontrado");
        if (actor.role !== "root") {
          if (target.role === "root" || args.role === "root" || Object.keys(overrides).length || Object.keys(target.permissionOverrides).length) {
            throw new AccessError("Solo Root puede cambiar las políticas de Root o las excepciones");
          }
          if (actor.allowedServerIds !== null && (scope === null || target.allowedServerIds === null
            || [...scope, ...target.allowedServerIds].some((id) => !actor.allowedServerIds?.includes(id)))) {
            throw new AccessError("El usuario o el alcance solicitado excede tu alcance");
          }
        }
        const user = await repository.updateUserPolicy(args.id, args.role, scope, overrides);
        if (!user) throw new MissingEntityError("Usuario no encontrado");
        await repository.addAudit(currentUser().id, "user.policy.updated", "user", user.id, { role: user.role });
        return user;
      }),
      createApiToken: guardResolver(async (_root: unknown, args: { label: string }) => {
        const created = await authentication.createApiToken(currentUser(), args.label);
        await repository.addAudit(currentUser().id, "auth.api-token.created", "api-token", created.id, { label: args.label });
        const { token, ...metadata } = created;
        return { token, metadata };
      }),
      revokeApiToken: guardResolver(async (_root: unknown, args: { id: string }) => {
        const removed = await repository.revokeApiToken(currentUser().id, args.id);
        if (removed) await repository.addAudit(currentUser().id, "auth.api-token.revoked", "api-token", args.id);
        return removed;
      }),
    },
    User: { permissionOverridesJson: (user: User) => JSON.stringify(user.permissionOverrides ?? {}) },
    AuditEvent: { detailsJson: (event: AuditEntry) => JSON.stringify(event.details ?? {}) },
  };
}
