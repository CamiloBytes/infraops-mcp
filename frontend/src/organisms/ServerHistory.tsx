import { useMemo } from "react";
import type { OperationRequest } from "@infraops/contracts";
import { Badge, Button, Panel, Status } from "../atoms";
import { date } from "../format";
import { usePanelResource } from "../hooks/usePanelResource";
import { formatOperationValue, interpretOperation, operationApprovalProgress, operationAuditRef } from "../operations";
import { table } from "../ui";

export function ServerOperationsHistory({ serverId, onExpired }: { serverId: string; onExpired: () => void }) {
  const resource = usePanelResource<{ operations: OperationRequest[] }>(
    "/api/operations",
    onExpired,
    "No se pudo cargar el historial de cambios del servidor.",
    ["operations"],
  );

  async function reload() {
    await resource.reload();
  }

  const operations = useMemo(
    () => (resource.data?.operations ?? []).filter((item) => item.serverId === serverId).slice(0, 15),
    [resource.data, serverId],
  );

  return <Panel>
    <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 className="m-0 font-display text-[22px] font-bold tracking-tight text-ink">Historial de cambios</h2>
        <p className="m-0 mt-1 text-[13px] text-muted">Últimas operaciones controladas solicitadas sobre este servidor, con estado, aprobaciones y evidencia.</p>
      </div>
      <Button variant="outline" disabled={resource.loading} onClick={reload}>{resource.loading ? "Actualizando…" : "Actualizar"}</Button>
    </div>
    {resource.error && <p role="alert" className="mb-3 rounded-lg border border-[#f0d0c1] bg-[#fff7f3] px-3 py-2 text-[12px] text-[#b55032]">{resource.error}</p>}
    {resource.loading && operations.length === 0 && <p role="status" className="text-sm text-muted">Cargando historial del servidor…</p>}
    {!resource.loading && operations.length === 0 && !resource.error && <p className="text-sm text-muted">No hay operaciones controladas registradas para este servidor.</p>}
    {operations.length > 0 && <div className={table.wrap}>
      <table className={table.root}>
        <thead><tr>
          <th className={table.th}>Operación</th>
          <th className={table.th}>Estado</th>
          <th className={table.th}>Aprobaciones</th>
          <th className={table.th}>Solicitó</th>
          <th className={table.th}>Fecha</th>
          <th className={table.th}>Resultado</th>
        </tr></thead>
        <tbody>
          {operations.map((item) => {
            const view = interpretOperation(item);
            const approval = operationApprovalProgress(item);
            return <tr key={item.id}>
              <td className={table.td}>
                <div className="font-semibold text-ink">{view.summary}</div>
                <div className="mt-1 font-mono text-[11px] text-muted">{item.operationId} · {item.id.slice(0, 8)}</div>
                <details className="mt-1 text-[11px] text-muted">
                  <summary className="cursor-pointer font-semibold text-brand">Ver evidencia</summary>
                  <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-2 gap-y-0.5 rounded-lg bg-brand-soft p-2">
                    {view.plan.target && <><dt className="font-semibold">Recurso</dt><dd className="m-0 break-all">{view.plan.target}</dd></>}
                    {view.plan.before !== undefined && <><dt className="font-semibold">Antes</dt><dd className="m-0 break-all">{formatOperationValue(view.plan.before)}</dd></>}
                    {view.plan.requested !== undefined && <><dt className="font-semibold">Solicitado</dt><dd className="m-0 break-all">{formatOperationValue(view.plan.requested)}</dd></>}
                    <dt className="font-semibold">Evidencia</dt><dd className="m-0 break-all font-mono text-[10px]">{operationAuditRef(item)}</dd>
                  </dl>
                </details>
              </td>
              <td className={table.td}><div className="flex flex-col items-start gap-1"><Status status={item.status} />{approval.partial && <Badge tone="warn" className="max-w-[220px] whitespace-normal text-left">{approval.label}</Badge>}</div></td>
              <td className={table.td}><span className="font-mono text-[11px]">{approval.approvalCount}/{approval.requiredApprovals}</span></td>
              <td className={table.td}>{item.requestedByName}</td>
              <td className={table.td}>{date(item.createdAt)}</td>
              <td className={table.td}><span className="text-[11px] text-muted">{view.resultText || "—"}</span></td>
            </tr>;
          })}
        </tbody>
      </table>
    </div>}
  </Panel>;
}
