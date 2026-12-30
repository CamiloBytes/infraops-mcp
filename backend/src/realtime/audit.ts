import type { CloudActionStatus, RealtimeTopic } from "@infraops/contracts";
import type { AuditDetails, InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import type { CloudAuditSpec, CloudRepository } from "../interfaces/cloud-repository.js";
import type { RealtimeHub } from "./hub.js";

export interface AuditRealtimeRecord {
  actorId: string | null;
  eventType: string;
  targetType?: string | null;
  targetId?: string | null;
  details?: AuditDetails | null;
}

function serverIdFromAudit(record: AuditRealtimeRecord): string | null {
  const detailServerId = record.details?.serverId;
  if (typeof detailServerId === "string" && detailServerId.length > 0) return detailServerId;
  if (record.targetType === "server" && typeof record.targetId === "string" && record.targetId.length > 0) return record.targetId;
  return null;
}

interface DomainInvalidation {
  topic: RealtimeTopic;
  type: string;
  payload: Record<string, unknown>;
}

function domainInvalidationFor(record: AuditRealtimeRecord): DomainInvalidation | null {
  const { eventType, targetId } = record;
  if (eventType === "user.local.created" || eventType === "user.policy.updated") {
    return { topic: "users", type: "user.updated", payload: { eventType, targetId: targetId ?? null } };
  }
  if (eventType.startsWith("role.permission.") || eventType.startsWith("settings.") || eventType.startsWith("operation.window.")) {
    return { topic: "settings", type: "settings.updated", payload: { eventType, targetId: targetId ?? null } };
  }
  if (eventType.startsWith("auth.api-token.")) {
    return { topic: "tokens", type: "token.updated", payload: { eventType, targetId: targetId ?? null } };
  }
  if (eventType === "server.created" || eventType === "server.updated" || eventType === "server.deleted" || eventType === "server.file_roots.updated") {
    return { topic: "servers", type: "server.updated", payload: { eventType, targetId: targetId ?? null } };
  }
  return null;
}

/** Publica la auditoría como evento de solo metadatos (sin `details`) y, si aplica, una invalidación de dominio. */
export function publishAuditEvent(realtime: RealtimeHub, record: AuditRealtimeRecord): void {
  try {
    const serverId = serverIdFromAudit(record);
    const resourceId = record.targetId ?? null;
    realtime.publish({
      topic: "audit",
      type: "audit.appended",
      serverId,
      resourceId,
      actorId: record.actorId,
      payload: {
        eventType: record.eventType,
        targetType: record.targetType ?? null,
        targetId: resourceId,
      },
    });
    const domain = domainInvalidationFor(record);
    if (domain) {
      realtime.publish({
        ...domain,
        serverId: domain.topic === "servers" ? resourceId : serverId,
        resourceId,
        actorId: record.actorId,
        payload: { ...domain.payload, source: "audit" },
      });
    }
  } catch {
    console.error("No se pudo publicar un evento de auditoría en tiempo real.");
  }
}

/**
 * Decora el repositorio de infraestructura para emitir eventos de auditoría y
 * de invalidación de dominio después de cada `addAudit` exitoso. El resto de
 * métodos se delegan sin cambios y conservan su `this` original.
 */
export function instrumentRepository<T extends InfrastructureRepository>(repository: T, realtime: RealtimeHub): T {
  return new Proxy(repository, {
    get(target, property, receiver) {
      if (property === "addAudit") {
        return async (actorId: string | null, eventType: string, targetType?: string, targetId?: string, details?: AuditDetails) => {
          await target.addAudit(actorId, eventType, targetType, targetId, details);
          publishAuditEvent(realtime, { actorId, eventType, targetType: targetType ?? null, targetId: targetId ?? null, details: details ?? null });
        };
      }
      const value = Reflect.get(target, property, receiver) as unknown;
      return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
    },
  });
}

function publishCloudAudit(realtime: RealtimeHub, actorId: string, audit: CloudAuditSpec, targetId: string, serverId: string | null): void {
  publishAuditEvent(realtime, {
    actorId,
    eventType: audit.eventType,
    targetType: audit.targetType,
    targetId,
    details: { ...(audit.details ?? {}), ...(serverId ? { serverId } : {}) },
  });
}

function publishCloudAction(
  realtime: RealtimeHub,
  actorId: string | null,
  audit: CloudAuditSpec,
  request: { id: string; instanceId: string; action: string; status: CloudActionStatus; requestedBy: string },
): void {
  realtime.publish({
    topic: "cloud",
    type: "cloud.action.updated",
    serverId: request.instanceId,
    resourceId: request.id,
    actorId,
    requestedBy: request.requestedBy,
    payload: {
      eventType: audit.eventType,
      actionId: request.id,
      instanceId: request.instanceId,
      action: request.action,
      status: request.status,
    },
  });
}

/**
 * Decora el repositorio cloud para emitir auditoría y eventos de acciones o
 * instancias; las escrituras de auditoría cloud ocurren dentro de sus propias
 * transacciones y no pasan por `InfrastructureRepository.addAudit`.
 */
export function instrumentCloudRepository<T extends CloudRepository>(repository: T, realtime: RealtimeHub): T {
  const wrapped = new Proxy(repository, {
    get(target, property, receiver) {
      const value = Reflect.get(target, property, receiver) as unknown;
      if (typeof value !== "function") return value;
      const bound = (value as (...args: unknown[]) => unknown).bind(target);
      if (property === "importInstance") {
        return async (connection: Parameters<T["importInstance"]>[0], instance: Parameters<T["importInstance"]>[1], actorId: string, audit: CloudAuditSpec) => {
          const result = await target.importInstance(connection, instance, actorId, audit);
          publishCloudAudit(realtime, actorId, audit, result.id, result.id);
          realtime.publish({
            topic: "cloud",
            type: "cloud.instance.updated",
            serverId: result.id,
            resourceId: result.id,
            actorId,
            payload: { eventType: audit.eventType, instanceId: result.id, provider: result.provider, state: result.state },
          });
          return result;
        };
      }
      if (property === "refreshInstance") {
        return async (id: string, instance: Parameters<T["refreshInstance"]>[1]) => {
          const result = await target.refreshInstance(id, instance);
          realtime.publish({
            topic: "cloud",
            type: "cloud.instance.updated",
            serverId: result.id,
            resourceId: result.id,
            actorId: null,
            payload: { eventType: "cloud.instance.refreshed", instanceId: result.id, provider: result.provider, state: result.state },
          });
          return result;
        };
      }
      if (property === "createRequest") {
        return async (instanceId: string, action: Parameters<T["createRequest"]>[1], actor: Parameters<T["createRequest"]>[2], audit: CloudAuditSpec) => {
          const result = await target.createRequest(instanceId, action, actor, audit);
          publishCloudAudit(realtime, actor.id, audit, result.id, instanceId);
          publishCloudAction(realtime, actor.id, audit, result);
          return result;
        };
      }
      if (property === "claimRequest") {
        return async (id: string, actor: Parameters<T["claimRequest"]>[1], decision: Parameters<T["claimRequest"]>[2], audit: CloudAuditSpec) => {
          const result = await target.claimRequest(id, actor, decision, audit);
          if (result) {
            publishCloudAudit(realtime, actor.id, audit, result.id, result.instanceId);
            publishCloudAction(realtime, actor.id, audit, result);
          }
          return result;
        };
      }
      if (property === "finishRequest") {
        return async (id: string, actorId: string, expected: CloudActionStatus[], status: CloudActionStatus, resultText: string, audit: CloudAuditSpec) => {
          const result = await target.finishRequest(id, actorId, expected, status, resultText, audit);
          if (result) {
            publishCloudAudit(realtime, actorId, audit, result.id, result.instanceId);
            publishCloudAction(realtime, actorId, audit, result);
          }
          return result;
        };
      }
      return bound;
    },
  });
  return wrapped;
}
