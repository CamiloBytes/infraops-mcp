import type { Role, User } from "../types/domain.js";
import { hasPermission } from "@infraops/contracts";

/**
 * Sobrescrituras de permisos por rol cargadas desde la base de datos.
 * Precedencia final: override de usuario → override de rol → permiso por defecto del rol.
 */
const rolePermissionOverrides = new Map<Role, Record<string, boolean>>();

export function setRolePermissionOverrides(role: Role, overrides: Record<string, boolean>): void {
  rolePermissionOverrides.set(role, { ...overrides });
}

export function replaceRolePermissionOverrides(entries: Array<{ role: Role; overrides: Record<string, boolean> }>): void {
  rolePermissionOverrides.clear();
  for (const entry of entries) rolePermissionOverrides.set(entry.role, { ...entry.overrides });
}

export function getRolePermissionOverrides(role: Role): Record<string, boolean> {
  return rolePermissionOverrides.get(role) ?? {};
}

export function can(user: Pick<User, "role"> & { permissionOverrides?: Record<string, boolean> }, permission: string): boolean {
  return hasPermission(user.role, user.permissionOverrides ?? {}, permission, getRolePermissionOverrides(user.role));
}

export function canAccessServer(user: User, serverId: string): boolean {
  return user.allowedServerIds === null || user.allowedServerIds.includes(serverId);
}

export function canApproveOwnAction(user: User, requesterId: string): boolean {
  return user.id !== requesterId && can(user, "actions:approve");
}
