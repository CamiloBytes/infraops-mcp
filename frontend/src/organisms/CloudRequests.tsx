import type { PublicUser } from "@infraops/contracts";
import { cloudActionLabel } from "../hooks/useCloudInventory";
import { useCloudApprovals } from "../hooks/useCloudApprovals";
import type { SessionFeedback } from "../hooks/useRevision";
import { QueryPage } from "../molecules/QueryPage";
import { can } from "../permissions";
import { date } from "../format";

const statusLabels: Record<string, string> = {
  pending: "Pendiente", executing: "Enviando", submitted: "Aceptada por el proveedor", rejected: "Rechazada",
  succeeded: "Resultado confirmado", failed: "Fallida", unknown: "Resultado incierto",
};

export function CloudRequests({ user, feedback }: { user: PublicUser; feedback: SessionFeedback }) {
  const approvals = useCloudApprovals(can(user, "cloud:read"), feedback);
  const [pendingId, setPendingId] = useState<string | null>(null);
  async function run(id: string, action: () => Promise<void>) {
    setPendingId(id);
    try { await action(); }
    finally { setPendingId(null); }
  }
  if (!can(user, "cloud:read")) return null;
  return <section className="cloud-section cloud-panel">
    <h2>Solicitudes de instancias AWS y Azure</h2>
    <p>Una operación aceptada puede tardar en finalizar. Verifica el estado del proveedor antes de confirmar su resultado.</p>
    <button className="button outline small" onClick={approvals.refresh}>Actualizar solicitudes cloud</button>
    <QueryPage result={approvals.result} retry={approvals.refresh}>
      {({ cloudActions }) => <div className="table-wrap"><table>
        <thead><tr><th>Instancia y acción</th><th>Solicitante</th><th>Estado</th><th>Resultado</th><th /></tr></thead>
        <tbody>{cloudActions.map((request) => {
          const reviewer = can(user, "cloud:approve") && user.id !== request.requestedBy;
          return <tr key={request.id}>
            <td><strong>{request.instanceName}</strong><div>{request.provider.toUpperCase()} · {request.action === "stop" && request.provider === "azure" ? "detener y desasignar" : cloudActionLabel(request.action)}</div><small>{date(request.createdAt)}</small></td>
            <td>{request.requestedByName}</td><td>{statusLabels[request.status]}</td><td>{request.result}</td>
            <td>{reviewer && request.status === "pending" && <div className="row-actions">
              <button className="mini-button" disabled={pendingId !== null} onClick={() => run(request.id, () => approvals.decide(request, true))}>Aprobar</button>
              <button className="mini-button" disabled={pendingId !== null} onClick={() => run(request.id, () => approvals.decide(request, false))}>Rechazar</button>
            </div>}
            {reviewer && ["submitted", "unknown", "executing"].includes(request.status) && <div className="row-actions">
              <button className="mini-button" disabled={pendingId !== null} onClick={() => run(request.id, () => approvals.resolve(request, true))}>Confirmar resultado</button>
              <button className="mini-button" disabled={pendingId !== null} onClick={() => run(request.id, () => approvals.resolve(request, false))}>Registrar fallo</button>
            </div>}</td>
          </tr>;
        })}</tbody>
      </table>{!cloudActions.length && <p className="cloud-empty">No hay solicitudes cloud visibles para tu cuenta.</p>}</div>}
    </QueryPage>
  </section>;
}
import { useState } from "react";
