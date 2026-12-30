import type { CloudActionRequest } from "@infraops/contracts";
import { gql } from "../api";
import { useQuery } from "./useQuery";
import { useRevision, type SessionFeedback } from "./useRevision";
import { cloudActionLabel } from "./useCloudInventory";
import { useFeedback } from "../providers/FeedbackProvider";

const query = `query { cloudActions { id instanceId instanceName provider action status requestedBy requestedByName approvedBy createdAt approvedAt finishedAt result } }`;

export function useCloudApprovals(enabled: boolean, feedback: SessionFeedback) {
  const { confirm, prompt } = useFeedback();
  const [revision, refresh] = useRevision(["cloud"]);
  const result = useQuery<{ cloudActions: CloudActionRequest[] }>(query, enabled, revision, feedback.onExpired);

  async function decide(request: CloudActionRequest, approve: boolean) {
    const actionDetail = request.action === "stop" && request.provider === "azure" ? "detener y desasignar" : cloudActionLabel(request.action);
    const confirmed = await confirm({
      title: approve ? "¿Aprobar solicitud cloud?" : "¿Rechazar solicitud cloud?",
      description: `${approve ? "Aprobar y enviar al proveedor" : "Rechazar"} ${actionDetail} sobre ${request.instanceName} (${request.provider.toUpperCase()}).`,
      confirmLabel: approve ? "Aprobar y enviar" : "Rechazar",
      tone: approve ? "default" : "danger",
    });
    if (!confirmed) return;
    try {
      const data = await gql<{ decideCloudAction: CloudActionRequest }>(
        "mutation($id: ID!, $approve: Boolean!) { decideCloudAction(id: $id, approve: $approve) { status result } }", { id: request.id, approve },
      );
      feedback.showToast(data.decideCloudAction.result ?? "Solicitud revisada");
      refresh();
    } catch (error) { feedback.handleError(error); }
  }

  async function resolve(request: CloudActionRequest, succeeded: boolean) {
    const note = await prompt({
      title: succeeded ? "Confirmar resultado de la operación" : "Registrar fallo de la operación",
      description: "Comprueba primero el proveedor. Describe cómo verificaste el resultado. Esta confirmación libera la instancia para nuevas solicitudes.",
      label: "Nota de verificación",
      placeholder: "Estado observado en el proveedor y cómo se comprobó",
      multiline: true,
      required: true,
      maxLength: 500,
      confirmLabel: succeeded ? "Confirmar resultado" : "Registrar fallo",
    });
    if (!note) return;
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
