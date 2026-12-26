import type { ActionRequest, ActionStatus, FileChangeRequest, ServiceAction } from "@infraops/contracts";
import { gql } from "../api";
import { useQuery } from "./useQuery";
import { useRevision, type SessionFeedback } from "./useRevision";

const query = "query { actions { id serverId serverName serviceName action requestedBy requestedByName approvedBy status createdAt finishedAt result } fileChanges { id serverId serverName operation paramsJson requestedBy requestedByName approvedBy status createdAt finishedAt result } }";

export function useApprovals(enabled: boolean, feedback: SessionFeedback) {
  const { onExpired, handleError, showToast } = feedback;
  const [revision, refresh] = useRevision();
  const result = useQuery<{ actions: ActionRequest[]; fileChanges: FileChangeRequest[] }>(query, enabled, revision, onExpired);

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

  return { result, refresh, request, decide, decideFileChange };
}
