import type { CloudAction, CloudConnectionInput } from "@infraops/contracts";
import type { CloudService } from "../services/cloud-service.js";
import { currentUser, guardResolver } from "./graphql-controller.js";

export function createCloudResolvers(service: CloudService) {
  return {
    Query: {
      cloudConnections: guardResolver(() => service.connections(currentUser())),
      discoverCloudInstances: guardResolver((_root: unknown, args: { connectionId: string }) => service.discover(currentUser(), args.connectionId)),
      cloudInstances: guardResolver(() => service.list(currentUser())),
      cloudActions: guardResolver(() => service.listRequests(currentUser())),
    },
    Mutation: {
      createCloudConnection: guardResolver((_root: unknown, args: { input: CloudConnectionInput }) => service.createConnection(currentUser(), args.input)),
      importCloudInstance: guardResolver((_root: unknown, args: { connectionId: string; resourceId: string; region: string }) =>
        service.importInstance(currentUser(), args.connectionId, args.resourceId, args.region)),
      refreshCloudInstance: guardResolver((_root: unknown, args: { id: string }) => service.refresh(currentUser(), args.id)),
      requestCloudAction: guardResolver((_root: unknown, args: { instanceId: string; action: CloudAction }) => service.request(currentUser(), args.instanceId, args.action)),
      decideCloudAction: guardResolver((_root: unknown, args: { id: string; approve: boolean }) => service.decide(currentUser(), args.id, args.approve)),
      resolveCloudAction: guardResolver((_root: unknown, args: { id: string; succeeded: boolean; note: string }) => service.resolve(currentUser(), args.id, args.succeeded, args.note)),
    },
  };
}
