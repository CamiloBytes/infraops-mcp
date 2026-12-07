import type { User } from "../types/domain.js";
import { hasPermission } from "@infraops/contracts";

export function can(user: User, permission: string): boolean {
  return hasPermission(user.role, user.permissionOverrides, permission);
}

export function canAccessServer(user: User, serverId: string): boolean {
  return user.allowedServerIds === null || user.allowedServerIds.includes(serverId);
}

export function canApproveOwnAction(user: User, requesterId: string): boolean {
  return user.id !== requesterId && can(user, "actions:approve");
}
