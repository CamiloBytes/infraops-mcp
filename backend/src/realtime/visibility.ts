import type { RealtimeEvent, RealtimeTopic } from "@infraops/contracts";
import type { User } from "../types/domain.js";
import { can, canAccessServer } from "../services/authorization-service.js";

/**
 * Autorización y visibilidad del canal de tiempo real.
 * Los temas disponibles se derivan de los permisos efectivos de la persona y
 * cada evento se filtra de nuevo por permiso, alcance y propiedad de la solicitud.
 */
export function allowedRealtimeTopics(user: User): RealtimeTopic[] {
  const topics: RealtimeTopic[] = [];
  if (can(user, "servers:read")) topics.push("operations", "actions", "file_changes", "servers");
  if (can(user, "cloud:read")) topics.push("cloud");
  if (can(user, "users:read")) topics.push("users");
  if (can(user, "settings:manage")) topics.push("settings");
  topics.push("tokens");
  if (can(user, "audit:read")) topics.push("audit");
  return topics;
}

export function isRealtimeEventVisible(user: User, event: RealtimeEvent): boolean {
  const inScope = !event.serverId || canAccessServer(user, event.serverId);
  switch (event.topic) {
    case "operations":
    case "actions":
      if (!can(user, "servers:read") || !inScope) return false;
      if (can(user, "actions:approve")) return true;
      return event.requestedBy === user.id;
    case "file_changes":
      if (!can(user, "servers:read") || !inScope) return false;
      if (can(user, "servers:files:write") || can(user, "servers:shares:manage")) return true;
      return event.requestedBy === user.id;
    case "servers":
      return can(user, "servers:read") && inScope;
    case "cloud":
      if (!can(user, "cloud:read") || !inScope) return false;
      if (event.type.startsWith("cloud.action.") && !can(user, "cloud:approve")) {
        return event.requestedBy === user.id;
      }
      return true;
    case "users":
      return can(user, "users:read") && inScope;
    case "settings":
      return can(user, "settings:manage");
    case "tokens":
      return event.actorId === user.id;
    case "audit":
      return can(user, "audit:read") && inScope;
    default:
      return false;
  }
}
