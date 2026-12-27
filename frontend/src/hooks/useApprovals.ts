import type { ActionRequest, ActionStatus, FileChangeRequest, OperationRequest, OperationStatus, ServiceAction } from "@infraops/contracts";
import { gql } from "../api";
import { useQuery } from "./useQuery";
import { useRevision, type SessionFeedback } from "./useRevision";
import { useFeedback } from "../providers/FeedbackProvider";

const query = "query { actions { id serverId serverName serviceName action requestedBy requestedByName approvedBy status createdAt finishedAt result } fileChanges { id serverId serverName operation paramsJson requestedBy requestedByName approvedBy status createdAt finishedAt result } operations { id operationId serverId serverName paramsJson planJson requestedBy requestedByName approvedBy status createdAt finishedAt result justification ticket attempts maxAttempts availableAt lastError breakGlass } }";

export function useApprovals(enabled: boolean, feedback: SessionFeedback) {
  const { onExpired, handleError, showToast } = feedback;
  const { confirm } = useFeedback();
  const [revision, refresh] = useRevision();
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
    const confirmed = await confirm({
      title: approve ? "¿Aprobar solicitud de servicio?" : "¿Rechazar solicitud de servicio?",
      description: approve ? "La operación se ejecutará en el servidor seleccionado." : "La solicitud quedará rechazada y no se ejecutará.",
      confirmLabel: approve ? "Aprobar y ejecutar" : "Rechazar",
      tone: approve ? "default" : "danger",
    });
    if (!confirmed) return;
    const field = approve ? "approveAction" : "rejectAction";
    try {
      const result = await gql<Record<typeof field, { status: ActionStatus }>>(
        `mutation($id: ID!) { ${field}(id: $id) { id status } }`, { id },
      );
      const failed = result[field].status === "failed";
      if (!approve) showToast("Solicitud rechazada");
      else if (failed) showToast("Solicitud aprobada. Falló la ejecución.", true);
      else showToast("Solicitud aprobada y ejecutada");
      refresh();
    } catch (error) { handleError(error); }
  }

  async function decideFileChange(id: string, approve: boolean) {
    const confirmed = await confirm({
      title: approve ? "¿Aprobar solicitud de archivos o permisos?" : "¿Rechazar solicitud de archivos o permisos?",
      description: approve ? "El cambio se ejecutará en el servidor seleccionado." : "La solicitud quedará rechazada y no se ejecutará.",
      confirmLabel: approve ? "Aprobar y ejecutar" : "Rechazar",
      tone: approve ? "default" : "danger",
    });
    if (!confirmed) return;
    try {
      const result = await gql<{ decideFileChange: { status: ActionStatus } }>(
        "mutation($id: ID!, $approve: Boolean!) { decideFileChange(id: $id, approve: $approve) { id status } }",
        { id, approve },
      );
      const failed = result.decideFileChange.status === "failed";
      if (!approve) showToast("Solicitud de archivos rechazada");
      else if (failed) showToast("Solicitud aprobada. Falló la ejecución.", true);
      else showToast("Solicitud de archivos aprobada y ejecutada");
      refresh();
    } catch (error) { handleError(error); }
  }

  async function decideOperation(id: string, approve: boolean) {
    const confirmed = await confirm({
      title: approve ? "¿Aprobar operación controlada?" : "¿Rechazar operación controlada?",
      description: approve ? "La operación se ejecutará en el servidor, se verificará el estado y se revertirá si falla." : "La solicitud quedará rechazada y no se ejecutará.",
      confirmLabel: approve ? "Aprobar y ejecutar" : "Rechazar",
      tone: approve ? "default" : "danger",
    });
    if (!confirmed) return;
    const field = approve ? "approveOperation" : "rejectOperation";
    try {
      const response = await gql<Record<typeof field, { status: OperationStatus }>>(
        `mutation($id: ID!) { ${field}(id: $id) { id status } }`, { id },
      );
      const status = response[field].status;
      if (!approve) showToast("Operación rechazada");
      else if (status === "failed") showToast("Operación aprobada. Falló la ejecución o verificación.", true);
      else if (status === "queued" || status === "running") showToast("Operación aprobada y encolada para ejecución");
      else showToast("Operación aprobada, ejecutada y verificada");
      refresh();
    } catch (error) { handleError(error); }
  }

  async function cancelOperation(id: string) {
    const confirmed = await confirm({
      title: "¿Cancelar solicitud de operación?",
      description: "La solicitud pendiente quedará cancelada y no se ejecutará en el servidor.",
      confirmLabel: "Cancelar solicitud",
      cancelLabel: "Volver",
      tone: "danger",
    });
    if (!confirmed) return;
    try {
      const response = await gql<{ cancelOperation: { status: OperationStatus } }>(
        "mutation($id: ID!) { cancelOperation(id: $id) { id status } }", { id },
      );
      if (response.cancelOperation.status === "cancelled") showToast("Solicitud de operación cancelada");
      else showToast("La solicitud ya no estaba pendiente", true);
      refresh();
    } catch (error) { handleError(error); }
  }

  async function retryOperation(id: string) {
    const confirmed = await confirm({
      title: "¿Reintentar operación fallida?",
      description: "Se creará una nueva solicitud pendiente con los mismos parámetros, justificación y ticket. Requerirá una nueva aprobación y se ejecutará en la cola.",
      confirmLabel: "Crear nueva solicitud",
      cancelLabel: "Cancelar",
    });
    if (!confirmed) return;
    try {
      const response = await gql<{ retryOperation: { id: string; status: OperationStatus } }>(
        "mutation($id: ID!) { retryOperation(id: $id) { id status } }", { id },
      );
      showToast(response.retryOperation.status === "pending" ? "Nueva solicitud creada y pendiente de aprobación" : "Solicitud de reintento creada");
      refresh();
    } catch (error) { handleError(error); }
  }

  return { result, refresh, request, decide, decideFileChange, decideOperation, cancelOperation, retryOperation };
}
