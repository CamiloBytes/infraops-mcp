import { createSchema } from "graphql-yoga";
import type { AuthenticationService, CloudService, InfrastructureService } from "../services/index.js";
import type { GraphqlContext } from "./context.js";
import { createCloudResolvers, createGraphqlResolvers } from "../controllers/index.js";

export const infraTypeDefs = /* GraphQL */ `
  enum Role { root admin operator reader }
  enum OperatingSystem { linux windows }
  enum Connector { ssh winrm }
  enum ServerLocation { on_premise aws azure }
  enum ServiceAction { start stop restart }
  enum ActionStatus { pending approved rejected succeeded failed }
  enum OperationStatus { pending approved queued running rejected succeeded failed cancelled }
  enum WindowKind { maintenance freeze }
  type OperationWindow { id: ID!, name: String!, kind: WindowKind!, serverId: ID, serverName: String, startsAt: String!, endsAt: String!, createdAt: String! }
  enum FileChangeOperation { create_folder create_shared_folder set_permissions write_text_file copy_path move_path delete_path }
  enum CloudProvider { aws azure }
  enum CloudActionStatus { pending executing submitted rejected succeeded failed unknown }
  type CloudConnection { id: ID!, name: String!, provider: CloudProvider!, scopeId: String!, regions: [String!]! }
  type DiscoveredInstance { resourceId: String!, name: String!, region: String!, state: String!, os: String! }
  type CloudInstance { id: ID!, connectionId: ID!, provider: CloudProvider!, scopeId: String!, resourceId: String!, name: String!, region: String!, state: String!, os: String!, syncedAt: String! }
  type CloudActionRequest { id: ID!, instanceId: ID!, instanceName: String!, provider: CloudProvider!, action: ServiceAction!, status: CloudActionStatus!, requestedBy: ID!, requestedByName: String!, approvedBy: ID, createdAt: String!, approvedAt: String, finishedAt: String, result: String }

  type User { id: ID!, email: String!, displayName: String!, role: Role!, provider: String!, allowedServerIds: [ID!], permissionOverridesJson: String! }
  type Server { id: ID!, name: String!, host: String!, os: OperatingSystem!, connector: Connector!, location: ServerLocation!, port: Int!, tags: [String!]!, fileRoots: [String!]!, credentialConfigured: Boolean!, createdAt: String! }
  type HealthSnapshot { hostname: String!, os: String!, uptime: String!, cpuLoad: String!, memory: String!, disk: String! }
  type ConnectionCheck { connected: Boolean!, message: String! }
  type ServiceInfo { name: String!, state: String!, description: String }
  type ActionRequest { id: ID!, serverId: ID!, serverName: String!, serviceName: String!, action: ServiceAction!, requestedBy: ID!, requestedByName: String!, approvedBy: ID, status: ActionStatus!, createdAt: String!, finishedAt: String, result: String }
  type FileChangeRequest { id: ID!, serverId: ID!, serverName: String!, operation: FileChangeOperation!, paramsJson: String!, requestedBy: ID!, requestedByName: String!, approvedBy: ID, status: ActionStatus!, createdAt: String!, finishedAt: String, result: String }
  type OperationRequest { id: ID!, operationId: String!, serverId: ID!, serverName: String!, paramsJson: String!, planJson: String!, requestedBy: ID!, requestedByName: String!, approvedBy: ID, status: OperationStatus!, createdAt: String!, finishedAt: String, result: String, justification: String, ticket: String, attempts: Int!, maxAttempts: Int!, requiredApprovals: Int!, approvalCount: Int!, approverIds: [ID!]!, availableAt: String!, lastError: String, breakGlass: Boolean! }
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
  input ServerInput { name: String!, host: String!, os: OperatingSystem!, connector: Connector!, location: ServerLocation, port: Int!, credentials: CredentialsInput!, tags: [String!]! = [], fileRoots: [String!] }
  input OperationWindowInput { name: String!, kind: WindowKind!, serverId: ID, startsAt: String!, endsAt: String! }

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
    fileChanges: [FileChangeRequest!]!
    operations: [OperationRequest!]!
    operation(id: ID!): OperationRequest!
    operationWindows: [OperationWindow!]!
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
    decideFileChange(id: ID!, approve: Boolean!): FileChangeRequest!
    approveOperation(id: ID!): OperationRequest!
    rejectOperation(id: ID!): OperationRequest!
    cancelOperation(id: ID!): OperationRequest!
    retryOperation(id: ID!): OperationRequest!
    createOperationWindow(input: OperationWindowInput!): OperationWindow!
    deleteOperationWindow(id: ID!): Boolean!
    updateUserPolicy(id: ID!, role: Role!, allowedServerIds: [ID!], permissionOverridesJson: String = "{}"): User!
    createApiToken(label: String!): CreatedApiToken!
    revokeApiToken(id: ID!): Boolean!
  }
`;

export function createInfraGraphqlSchema(infrastructure: InfrastructureService, authentication: AuthenticationService, cloud: CloudService) {
  const base = createGraphqlResolvers(infrastructure, authentication);
  const cloudResolvers = createCloudResolvers(cloud);
  return createSchema<GraphqlContext>({
    typeDefs: infraTypeDefs,
    resolvers: { ...base, Query: { ...base.Query, ...cloudResolvers.Query }, Mutation: { ...base.Mutation, ...cloudResolvers.Mutation } },
  });
}
