import { hasPermission, type PublicUser } from "@infraops/contracts";

export function can(user: PublicUser, permission: string): boolean {
  const overrides = JSON.parse(user.permissionOverridesJson) as Record<string, boolean>;
  return hasPermission(user.role, overrides, permission, user.rolePermissions ?? {});
}
