import type { ActionRequest, FileChangeRequest, OperationRequest } from "@infraops/contracts";
import type { RealtimeHub } from "./hub.js";

export interface OperationRealtimeExtra {
  actorId?: string | null;
  target?: string | null;
  status?: string;
  approvalCount?: number;
  requiredApprovals?: number;
}

function planDetails(planJson: string): { target: string | null; summary: string | null } {
  try {
    const plan = JSON.parse(planJson) as { target?: unknown; summary?: unknown };
    return {
      target: typeof plan.target === "string" ? plan.target : null,
      summary: typeof plan.summary === "string" ? plan.summary : null,
    };
  } catch {
    return { target: null, summary: null };
  }
}

/** Publica una transición del ciclo de vida de una operación controlada (sin parámetros ni secretos). */
export function publishOperationEvent(
  realtime: RealtimeHub,
  event: string,
  operation: OperationRequest,
  extra: OperationRealtimeExtra = {},
): void {
  try {
    const plan = planDetails(operation.planJson);
    realtime.publish({
      topic: "operations",
      type: event,
      serverId: operation.serverId,
      resourceId: operation.id,
      actorId: extra.actorId ?? null,
      requestedBy: operation.requestedBy,
      payload: {
        event,
        operationId: operation.id,
        operationType: operation.operationId,
        serverId: operation.serverId,
        serverName: operation.serverName,
        status: extra.status ?? operation.status,
        target: extra.target ?? plan.target,
        summary: plan.summary,
        approvalCount: extra.approvalCount ?? operation.approvalCount ?? null,
        requiredApprovals: extra.requiredApprovals ?? operation.requiredApprovals ?? null,
        actorId: extra.actorId ?? null,
        requestedBy: operation.requestedBy,
        requestedByName: operation.requestedByName,
      },
    });
  } catch {
    console.error("No se pudo publicar un evento de operación en tiempo real.");
  }
}

export function publishActionEvent(realtime: RealtimeHub, eventType: string, action: ActionRequest, actorId: string | null = null): void {
  try {
    realtime.publish({
      topic: "actions",
      type: eventType,
      serverId: action.serverId,
      resourceId: action.id,
      actorId,
      requestedBy: action.requestedBy,
      payload: {
        eventType,
        actionId: action.id,
        serverId: action.serverId,
        serviceName: action.serviceName,
        action: action.action,
        status: action.status,
      },
    });
  } catch {
    console.error("No se pudo publicar un evento de acción en tiempo real.");
  }
}

export function publishFileChangeEvent(realtime: RealtimeHub, eventType: string, request: FileChangeRequest, actorId: string | null = null): void {
  try {
    realtime.publish({
      topic: "file_changes",
      type: eventType,
      serverId: request.serverId,
      resourceId: request.id,
      actorId,
      requestedBy: request.requestedBy,
      payload: {
        eventType,
        requestId: request.id,
        serverId: request.serverId,
        operation: request.operation,
        status: request.status,
      },
    });
  } catch {
    console.error("No se pudo publicar un evento de archivos en tiempo real.");
  }
}
