import type { ActionRequest, ActionStatus, FileChangeRequest, OperationRequest, OperationStatus, ServiceAction } from "@infraops/contracts";
import { gql } from "../api";
import { runConfirmedMutation } from "../operations";
import { useQuery } from "./useQuery";
import { useRevision, type SessionFeedback } from "./useRevision";
import { useFeedback } from "../providers/FeedbackProvider";

const query = "query { actions { id serverId serverName serviceName action requestedBy requestedByName approvedBy status createdAt finishedAt result } fileChanges { id serverId serverName operation paramsJson requestedBy requestedByName approvedBy status createdAt finishedAt result } operations { id operationId serverId serverName paramsJson planJson requestedBy requestedByName approvedBy status createdAt finishedAt result justification ticket attempts maxAttempts requiredApprovals approvalCount approverIds availableAt lastError breakGlass } }";

export function useApprovals(enabled: boolean, feedback: SessionFeedback) {
  const { onExpired, handleError, showToast } = feedback;
  const { confirm } = useFeedback();
  const [revision, refresh] = useRevision(["operations", "actions", "file_changes"]);
  const result = useQuery<{ actions: ActionRequest[]; fileChanges: FileChangeRequest[]; operations: OperationRequest[] }>(query, enabled, revision, onExpired);

  async function request(serverId: string, serviceName: string, action: ServiceAction) {
    try {
      await gql(`mutation($serverId: ID!, $serviceName: String!, $action: ServiceAction!) {
        requestServiceAction(serverId: $serverId, serviceName: $serviceName, action: $action) { id }
      }`, { serverId, serviceName, action });
      showToast("Solicitud enviada para aprobación");
      refresh();
    } catch (error) { handleError(error); }
  }

  async function decide(id: string, approve: boolean) {
    const field = approve ? "approveAction" : "rejectAction";
    await runConfirmedMutation({
      confirm,
      confirmation: {
        title: approve ? "¿Aprobar solicitud de servicio?" : "¿Rechazar solicitud de servicio?",
        description: approve ? "La operación se ejecutará en el servidor seleccionado." : "La solicitud quedará rechazada y no se ejecutará.",
        confirmLabel: approve ? "Aprobar y ejecutar" : "Rechazar",
        tone: approve ? "default" : "danger",
      },
      mutate: () => gql<Record<typeof field, { status: ActionStatus }>>(
        `mutation($id: ID!) { ${field}(id: $id) { id status } }`, { id },
      ),
      toast: showToast,
      refresh,
      handleError,
      message: (response) => {
        if (!approve) return { text: "Solicitud rechazada" };
        if (response[field].status === "failed") return { text: "Solicitud aprobada. Falló la ejecución.", error: true };
        return { text: "Solicitud aprobada y ejecutada" };
      },
    });
  }

  async function decideFileChange(id: string, approve: boolean) {
    await runConfirmedMutation({
      confirm,
      confirmation: {
        title: approve ? "¿Aprobar solicitud de archivos o permisos?" : "¿Rechazar solicitud de archivos o permisos?",
        description: approve ? "El cambio se ejecutará en el servidor seleccionado." : "La solicitud quedará rechazada y no se ejecutará.",
        confirmLabel: approve ? "Aprobar y ejecutar" : "Rechazar",
        tone: approve ? "default" : "danger",
      },
      mutate: () => gql<{ decideFileChange: { status: ActionStatus } }>(
        "mutation($id: ID!, $approve: Boolean!) { decideFileChange(id: $id, approve: $approve) { id status } }",
        { id, approve },
      ),
      toast: showToast,
      refresh,
      handleError,
      message: (response) => {
        if (!approve) return { text: "Solicitud de archivos rechazada" };
        if (response.decideFileChange.status === "failed") return { text: "Solicitud aprobada. Falló la ejecución.", error: true };
        return { text: "Solicitud de archivos aprobada y ejecutada" };
      },
    });
  }

  async function decideOperation(id: string, approve: boolean) {
    const field = approve ? "approveOperation" : "rejectOperation";
    await runConfirmedMutation({
      confirm,
      confirmation: {
        title: approve ? "¿Aprobar operación controlada?" : "¿Rechazar operación controlada?",
        description: approve ? "La operación se ejecutará en el servidor, se verificará el estado y se revertirá si falla." : "La solicitud quedará rechazada y no se ejecutará.",
        confirmLabel: approve ? "Aprobar y ejecutar" : "Rechazar",
        tone: approve ? "default" : "danger",
      },
      mutate: () => gql<Record<typeof field, { id: string; status: OperationStatus; approvalCount: number; requiredApprovals: number; approverIds: string[] }>>(
        `mutation($id: ID!) { ${field}(id: $id) { id status approvalCount requiredApprovals approverIds } }`, { id },
      ),
      toast: showToast,
      refresh,
      handleError,
      message: (response) => {
        const operation = response[field];
        const status = operation.status;
        if (!approve) return { text: "Operación rechazada" };
        if (status === "failed") return { text: "Operación aprobada. Falló la ejecución o verificación.", error: true };
        if (status === "pending") {
          const required = Math.max(1, operation.requiredApprovals ?? 1);
          const count = Math.max(0, operation.approvalCount ?? 0);
          const remaining = Math.max(0, required - count);
          return {
            text: remaining > 0
              ? `Aprobación registrada (${count}/${required}). ${remaining === 1 ? "Falta 1 aprobación" : `Faltan ${remaining} aprobaciones`} de otra persona.`
              : "Aprobación registrada; la operación sigue pendiente.",
          };
        }
        if (status === "queued" || status === "running") return { text: "Operación aprobada y encolada para ejecución" };
        return { text: "Operación aprobada, ejecutada y verificada" };
      },
    });
  }

  async function cancelOperation(id: string) {
    await runConfirmedMutation({
      confirm,
      confirmation: {
        title: "¿Cancelar solicitud de operación?",
        description: "La solicitud pendiente quedará cancelada y no se ejecutará en el servidor.",
        confirmLabel: "Cancelar solicitud",
        cancelLabel: "Volver",
        tone: "danger",
      },
      mutate: () => gql<{ cancelOperation: { status: OperationStatus } }>(
        "mutation($id: ID!) { cancelOperation(id: $id) { id status } }", { id },
      ),
      toast: showToast,
      refresh,
      handleError,
      message: (response) => response.cancelOperation.status === "cancelled"
        ? { text: "Solicitud de operación cancelada" }
        : { text: "La solicitud ya no estaba pendiente", error: true },
    });
  }

  async function retryOperation(id: string) {
    await runConfirmedMutation({
      confirm,
      confirmation: {
        title: "¿Reintentar operación fallida?",
        description: "Se creará una nueva solicitud pendiente con los mismos parámetros, justificación y ticket. Requerirá una nueva aprobación y se ejecutará en la cola.",
        confirmLabel: "Crear nueva solicitud",
        cancelLabel: "Cancelar",
      },
      mutate: () => gql<{ retryOperation: { id: string; status: OperationStatus } }>(
        "mutation($id: ID!) { retryOperation(id: $id) { id status } }", { id },
      ),
      toast: showToast,
      refresh,
      handleError,
      message: (response) => ({
        text: response.retryOperation.status === "pending"
          ? "Nueva solicitud creada y pendiente de aprobación"
          : "Solicitud de reintento creada",
      }),
    });
  }

  return { result, refresh, request, decide, decideFileChange, decideOperation, cancelOperation, retryOperation };
}
