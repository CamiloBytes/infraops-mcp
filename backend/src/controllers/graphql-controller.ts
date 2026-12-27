import { GraphQLError } from "graphql";
import type { AuditEntry } from "../interfaces/index.js";
import type { AuthenticationService } from "../services/index.js";
import { AccessError, ConnectorError, MissingEntityError, ValidationError } from "../services/index.js";
import type { InfrastructureService } from "../services/index.js";
import { graphqlUserContext } from "../graphql/context.js";
import type { Role, ServerRegistrationInput, ServiceAction, User } from "../types/domain.js";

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

export function createGraphqlResolvers(infrastructure: InfrastructureService, authentication: AuthenticationService) {
  return {
    Query: {
      me: () => graphqlUserContext.getStore() ?? null,
      servers: guardResolver(() => infrastructure.listServers(currentUser())),
      serverHealth: guardResolver((_root: unknown, args: { id: string }) => infrastructure.serverHealth(currentUser(), args.id)),
      checkServerConnection: guardResolver((_root: unknown, args: { serverId: string }) => infrastructure.checkServerConnection(currentUser(), args.serverId)),
      services: guardResolver((_root: unknown, args: { serverId: string }) => infrastructure.listServices(currentUser(), args.serverId)),
      actions: guardResolver(() => infrastructure.listActions(currentUser())),
      action: guardResolver((_root: unknown, args: { id: string }) => infrastructure.getAction(currentUser(), args.id)),
      fileChanges: guardResolver(() => infrastructure.listFileChanges(currentUser())),
      operations: guardResolver(() => infrastructure.listOperations(currentUser())),
      operation: guardResolver((_root: unknown, args: { id: string }) => infrastructure.getOperation(currentUser(), args.id)),
      operationWindows: guardResolver(() => infrastructure.listOperationWindows(currentUser())),
      users: guardResolver(() => authentication.listUsers(currentUser())),
      audit: guardResolver((_root: unknown, args: { limit?: number }) => infrastructure.listAudit(currentUser(), args.limit ?? 100)),
      apiTokens: guardResolver(() => authentication.listApiTokens(currentUser())),
    },
    Mutation: {
      createServer: guardResolver((_root: unknown, args: { input: ServerRegistrationInput }) =>
        infrastructure.registerServer(currentUser(), args.input)),
      updateServer: guardResolver((_root: unknown, args: { id: string; input: ServerRegistrationInput }) =>
        infrastructure.updateServer(currentUser(), args.id, args.input)),
      deleteServer: guardResolver((_root: unknown, args: { id: string }) =>
        infrastructure.deleteServer(currentUser(), args.id)),
      requestServiceAction: guardResolver((_root: unknown, args: { serverId: string; serviceName: string; action: ServiceAction }) =>
        infrastructure.requestServiceAction(currentUser(), args.serverId, args.serviceName, args.action)),
      approveAction: guardResolver((_root: unknown, args: { id: string }) =>
        infrastructure.approveAction(currentUser(), args.id)),
      rejectAction: guardResolver((_root: unknown, args: { id: string }) =>
        infrastructure.rejectAction(currentUser(), args.id)),
      decideFileChange: guardResolver((_root: unknown, args: { id: string; approve: boolean }) =>
        infrastructure.decideFileChange(currentUser(), args.id, args.approve)),
      approveOperation: guardResolver((_root: unknown, args: { id: string }) =>
        infrastructure.approveOperation(currentUser(), args.id)),
      rejectOperation: guardResolver((_root: unknown, args: { id: string }) =>
        infrastructure.rejectOperation(currentUser(), args.id)),
      cancelOperation: guardResolver((_root: unknown, args: { id: string }) =>
        infrastructure.cancelOperation(currentUser(), args.id)),
      retryOperation: guardResolver((_root: unknown, args: { id: string }) =>
        infrastructure.retryOperation(currentUser(), args.id)),
      createOperationWindow: guardResolver((_root: unknown, args: { input: { name: string; kind: string; serverId?: string | null; startsAt: string; endsAt: string } }) =>
        infrastructure.createOperationWindow(currentUser(), args.input)),
      deleteOperationWindow: guardResolver((_root: unknown, args: { id: string }) =>
        infrastructure.deleteOperationWindow(currentUser(), args.id)),
      updateUserPolicy: guardResolver((_root: unknown, args: { id: string; role: Role; allowedServerIds?: string[] | null; permissionOverridesJson: string }) =>
        authentication.updateUserPolicy(currentUser(), args)),
      createApiToken: guardResolver(async (_root: unknown, args: { label: string }) => {
        const created = await authentication.createApiToken(currentUser(), args.label);
        const { token, ...metadata } = created;
        return { token, metadata };
      }),
      revokeApiToken: guardResolver((_root: unknown, args: { id: string }) =>
        authentication.revokeApiToken(currentUser(), args.id)),
    },
    User: { permissionOverridesJson: (user: User) => JSON.stringify(user.permissionOverrides ?? {}) },
    AuditEvent: { detailsJson: (event: AuditEntry) => JSON.stringify(event.details ?? {}) },
  };
}
