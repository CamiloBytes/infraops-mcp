import { useState } from "react";
import type { PublicUser } from "@infraops/contracts";
import { cloudActionLabel, useCloudApprovals } from "../hooks";
import type { SessionFeedback } from "../hooks";
import { QueryPage } from "../molecules";
import { Button, Panel } from "../atoms";
import { can } from "../permissions";
import { date } from "../format";
import { table } from "../ui";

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
  return <Panel className="mt-4">
    <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 className="font-display text-[22px] font-bold tracking-tight text-ink">Solicitudes de instancias AWS y Azure</h2>
        <p className="m-0 mt-1 text-[13px] text-muted">Una operación aceptada puede tardar en finalizar. Verifica el estado del proveedor antes de confirmar su resultado.</p>
      </div>
      <Button variant="outline" className="min-h-[34px]" onClick={approvals.refresh}>Actualizar solicitudes cloud</Button>
    </div>
    <QueryPage result={approvals.result} retry={approvals.refresh}>
      {({ cloudActions }) => <div className={table.wrap}><table className={table.root}>
        <thead><tr><th className={table.th}>Instancia y acción</th><th className={table.th}>Solicitante</th><th className={table.th}>Estado</th><th className={table.th}>Resultado</th><th className={table.th} /></tr></thead>
        <tbody>{cloudActions.map((request) => {
          const reviewer = can(user, "cloud:approve") && user.id !== request.requestedBy;
          return <tr key={request.id}>
            <td className={table.td}><strong>{request.instanceName}</strong><div className="mt-1 text-muted">{request.provider.toUpperCase()} · {request.action === "stop" && request.provider === "azure" ? "detener y desasignar" : cloudActionLabel(request.action)}</div><small className="text-muted">{date(request.createdAt)}</small></td>
            <td className={table.td}>{request.requestedByName}</td><td className={table.td}>{statusLabels[request.status]}</td><td className={table.td}>{request.result}</td>
            <td className={table.td}>
              {reviewer && request.status === "pending" && <div className="flex flex-wrap gap-1.5">
                <Button variant="mini" disabled={pendingId !== null} onClick={() => run(request.id, () => approvals.decide(request, true))}>Aprobar</Button>
                <Button variant="mini" disabled={pendingId !== null} onClick={() => run(request.id, () => approvals.decide(request, false))}>Rechazar</Button>
              </div>}
              {reviewer && ["submitted", "unknown", "executing"].includes(request.status) && <div className="flex flex-wrap gap-1.5">
                <Button variant="mini" disabled={pendingId !== null} onClick={() => run(request.id, () => approvals.resolve(request, true))}>Confirmar resultado</Button>
                <Button variant="mini" disabled={pendingId !== null} onClick={() => run(request.id, () => approvals.resolve(request, false))}>Registrar fallo</Button>
              </div>}
            </td>
          </tr>;
        })}</tbody>
      </table>{!cloudActions.length && <p className="px-4 py-6 text-[13px] text-muted">No hay solicitudes cloud visibles para tu cuenta.</p>}</div>}
    </QueryPage>
  </Panel>;
}
