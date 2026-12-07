import { createSchema } from "graphql-yoga";
import type { InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import type { AuthenticationService } from "../services/authentication-service.js";
import type { InfrastructureService } from "../services/infrastructure-service.js";
import type { GraphqlContext } from "./context.js";
import { createGraphqlResolvers } from "../controllers/graphql-controller.js";
import { createCloudResolvers } from "../controllers/cloud-controller.js";
import type { CloudService } from "../services/cloud-service.js";

export const infraTypeDefs = /* GraphQL */ `
  enum Role { root admin operator reader }
  enum OperatingSystem { linux windows }
  enum Connector { ssh winrm }
  enum ServerLocation { on_premise aws azure }
  enum ServiceAction { start stop restart }
  enum ActionStatus { pending approved rejected succeeded failed }
  enum CloudProvider { aws azure }
  enum CloudActionStatus { pending executing submitted rejected succeeded failed unknown }
  type CloudConnection { id: ID!, name: String!, provider: CloudProvider!, scopeId: String!, regions: [String!]! }
  type DiscoveredInstance { resourceId: String!, name: String!, region: String!, state: String!, os: String! }
  type CloudInstance { id: ID!, connectionId: ID!, provider: CloudProvider!, scopeId: String!, resourceId: String!, name: String!, region: String!, state: String!, os: String!, syncedAt: String! }
  type CloudActionRequest { id: ID!, instanceId: ID!, instanceName: String!, provider: CloudProvider!, action: ServiceAction!, status: CloudActionStatus!, requestedBy: ID!, requestedByName: String!, approvedBy: ID, createdAt: String!, approvedAt: String, finishedAt: String, result: String }

  type User { id: ID!, email: String!, displayName: String!, role: Role!, provider: String!, allowedServerIds: [ID!], permissionOverridesJson: String! }
  type Server { id: ID!, name: String!, host: String!, os: OperatingSystem!, connector: Connector!, location: ServerLocation!, port: Int!, tags: [String!]!, credentialConfigured: Boolean!, createdAt: String! }
  type HealthSnapshot { hostname: String!, os: String!, uptime: String!, cpuLoad: String!, memory: String!, disk: String! }
  type ConnectionCheck { connected: Boolean!, message: String! }
  type ServiceInfo { name: String!, state: String!, description: String }
  type ActionRequest { id: ID!, serverId: ID!, serverName: String!, serviceName: String!, action: ServiceAction!, requestedBy: ID!, requestedByName: String!, approvedBy: ID, status: ActionStatus!, createdAt: String!, finishedAt: String, result: String }
  type AuditEvent { id: ID!, eventType: String!, targetType: String, targetId: String, detailsJson: String!, createdAt: String!, email: String, displayName: String }
  type ApiToken { id: ID!, label: String!, createdAt: String!, lastUsedAt: String }
  type CreatedApiToken { token: String!, metadata: ApiToken! }

  input CredentialsInput { username: String!, password: String, privateKey: String, passphrase: String, hostFingerprint: String }
  enum CloudAuthMode { runtime profile keys managed workload secret cli }
  input CloudConnectionInput {
    name: String!, provider: CloudProvider!, scopeId: String!, regions: [String!]!, authMode: CloudAuthMode!
    profile: String, accessKeyId: String, secretAccessKey: String, sessionToken: String
    tenantId: String, clientId: String, clientSecret: String
  }
  input ServerInput { name: String!, host: String!, os: OperatingSystem!, connector: Connector!, location: ServerLocation, port: Int!, credentials: CredentialsInput!, tags: [String!]! = [] }

  type Query {
    cloudConnections: [CloudConnection!]!
    discoverCloudInstances(connectionId: ID!): [DiscoveredInstance!]!
    cloudInstances: [CloudInstance!]!
    cloudActions: [CloudActionRequest!]!
    me: User
    servers: [Server!]!
    serverHealth(id: ID!): HealthSnapshot!
    checkServerConnection(serverId: ID!): ConnectionCheck!
    services(serverId: ID!): [ServiceInfo!]!
    actions: [ActionRequest!]!
    action(id: ID!): ActionRequest
    users: [User!]!
    audit(limit: Int = 100): [AuditEvent!]!
    apiTokens: [ApiToken!]!
  }

  type Mutation {
    createCloudConnection(input: CloudConnectionInput!): CloudConnection!
    importCloudInstance(connectionId: ID!, resourceId: String!, region: String!): CloudInstance!
    refreshCloudInstance(id: ID!): CloudInstance!
    requestCloudAction(instanceId: ID!, action: ServiceAction!): CloudActionRequest!
    decideCloudAction(id: ID!, approve: Boolean!): CloudActionRequest!
    resolveCloudAction(id: ID!, succeeded: Boolean!, note: String!): CloudActionRequest!
    createServer(input: ServerInput!): Server!
    updateServer(id: ID!, input: ServerInput!): Server!
    deleteServer(id: ID!): Boolean!
    requestServiceAction(serverId: ID!, serviceName: String!, action: ServiceAction!): ActionRequest!
    approveAction(id: ID!): ActionRequest!
    rejectAction(id: ID!): ActionRequest!
    updateUserPolicy(id: ID!, role: Role!, allowedServerIds: [ID!], permissionOverridesJson: String = "{}"): User!
    createApiToken(label: String!): CreatedApiToken!
    revokeApiToken(id: ID!): Boolean!
  }
`;

export function createInfraGraphqlSchema(repository: InfrastructureRepository, infrastructure: InfrastructureService, authentication: AuthenticationService, cloud: CloudService) {
  const base = createGraphqlResolvers(repository, infrastructure, authentication);
  const cloudResolvers = createCloudResolvers(cloud);
  return createSchema<GraphqlContext>({
    typeDefs: infraTypeDefs,
    resolvers: { ...base, Query: { ...base.Query, ...cloudResolvers.Query }, Mutation: { ...base.Mutation, ...cloudResolvers.Mutation } },
  });
}
