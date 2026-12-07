import type { CloudActionRequest } from "@infraops/contracts";
import { gql } from "../api";
import { useQuery } from "./useQuery";
import { useRevision, type SessionFeedback } from "./useRevision";

const query = `query { cloudActions { id instanceId instanceName provider action status requestedBy requestedByName approvedBy createdAt approvedAt finishedAt result } }`;

export function useCloudApprovals(enabled: boolean, feedback: SessionFeedback) {
  const [revision, refresh] = useRevision();
  const result = useQuery<{ cloudActions: CloudActionRequest[] }>(query, enabled, revision, feedback.onExpired);

  async function decide(request: CloudActionRequest, approve: boolean) {
    if (!window.confirm(`${approve ? "Aprobar y enviar al proveedor" : "Rechazar"} la acción ${request.action} sobre ${request.instanceName}${request.provider === "azure" && request.action === "stop" ? " (detener y desasignar)" : ""}?`)) return;
    try {
      const data = await gql<{ decideCloudAction: CloudActionRequest }>(
        "mutation($id: ID!, $approve: Boolean!) { decideCloudAction(id: $id, approve: $approve) { status result } }", { id: request.id, approve },
      );
      feedback.showToast(data.decideCloudAction.result ?? "Solicitud revisada");
      refresh();
    } catch (error) { feedback.handleError(error); }
  }

  async function resolve(request: CloudActionRequest, succeeded: boolean) {
    const note = window.prompt("Comprueba primero el proveedor. Describe cómo verificaste el resultado. Esta confirmación libera la instancia para nuevas solicitudes.");
    if (!note?.trim()) return;
    try {
      await gql("mutation($id: ID!, $succeeded: Boolean!, $note: String!) { resolveCloudAction(id: $id, succeeded: $succeeded, note: $note) { id } }", {
        id: request.id, succeeded, note,
      });
      feedback.showToast("Resultado conciliado");
      refresh();
    } catch (error) { feedback.handleError(error); }
  }

  return { result, refresh, decide, resolve };
}
