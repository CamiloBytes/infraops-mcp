import { useMemo, useState } from "react";
import type { OperationRequest, OperationStatus } from "@infraops/contracts";
import { Badge, Button, Select, Status } from "../atoms";
import { EmptyState, PageHeading } from "../molecules";
import { usePanelResource } from "../hooks/usePanelResource";
import { formatOperationValue, interpretOperation, operationAuditRef, parseOperationParams } from "../operations";
import { usePanel } from "./Dashboard";
import { table } from "../ui";

const statusOptions: Array<{ value: OperationStatus | "all"; label: string }> = [
  { value: "all", label: "Todos los estados" },
  { value: "pending", label: "Pendientes" },
  { value: "queued", label: "En cola" },
  { value: "running", label: "En ejecución" },
  { value: "succeeded", label: "Completadas" },
  { value: "failed", label: "Fallidas" },
  { value: "rejected", label: "Rechazadas" },
  { value: "cancelled", label: "Canceladas" },
];

function formatDate(value: string | null): string {
  if (!value) return "—";
  try {
    return new Intl.DateTimeFormat("es-CO", { dateStyle: "short", timeStyle: "medium" }).format(new Date(value));
  } catch {
    return value;
  }
}

export function OperationsHistoryPage() {
  const { feedback } = usePanel();
  const resource = usePanelResource<{ operations: OperationRequest[] }>(
    "/api/operations",
    feedback.onExpired,
    "No se pudo cargar el historial de trabajos.",
    ["operations"],
  );
  const [statusFilter, setStatusFilter] = useState<OperationStatus | "all">("all");

  async function reload() {
    await resource.reload();
  }

  const operations = useMemo(() => resource.data?.operations ?? [], [resource.data]);
  const filtered = useMemo(
    () => operations.filter((item) => statusFilter === "all" || item.status === statusFilter),
    [operations, statusFilter],
  );
  const loading = resource.loading;
  const error = resource.error;

  return <>
    <PageHeading eyebrow="Operación controlada" title="Trabajos" subtitle="Historial de solicitudes, intentos de cola, ejecución y resultado por trabajo." action={<Button variant="outline" disabled={loading} onClick={reload}>{loading ? "Actualizando…" : "Actualizar"}</Button>} />
    <div className="mb-4 flex flex-wrap items-center gap-3">
      <Select aria-label="Filtrar trabajos por estado" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value as OperationStatus | "all")}>
        {statusOptions.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
      </Select>
      <span className="text-[12px] text-muted">{filtered.length} de {operations.length} trabajos</span>
    </div>
    {error && <p role="alert" className="mb-4 rounded-md border border-[#f0d0c1] bg-[#fff7f3] px-3 py-2 text-[12px] text-[#b55032]">{error}</p>}
    <div className={table.wrap}>
      <table className={table.root}>
        <thead><tr>
          <th className={table.th}>Trabajo</th><th className={table.th}>Servidor</th><th className={table.th}>Solicitó</th>
          <th className={table.th}>Estado</th><th className={table.th}>Intentos</th><th className={table.th}>Creado</th><th className={table.th}>Finalizado</th>
        </tr></thead>
        <tbody>
          {filtered.map((item) => {
            const view = interpretOperation(item);
            const plan = view.plan;
            const params = parseOperationParams(item);
            const auditRef = operationAuditRef(item);
            return <tr key={item.id}>
              <td className={table.td}>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-semibold text-ink">{view.summary}</span>
                  {item.breakGlass && <Badge tone="warn">Break-glass</Badge>}
                </div>
                <div className="mt-1 font-mono text-[11px] text-muted">{item.operationId} · {item.id.slice(0, 8)}</div>
                <details className="mt-2 text-[11px] text-muted">
                  <summary className="cursor-pointer font-semibold text-brand">Ver detalle</summary>
                  <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-2 gap-y-1 rounded-lg bg-brand-soft p-2.5">
                    {plan.target && <><dt className="font-semibold">Objetivo</dt><dd className="m-0 break-all">{plan.target}</dd></>}
                    {plan.before !== undefined && <><dt className="font-semibold">Antes</dt><dd className="m-0 break-all">{formatOperationValue(plan.before)}</dd></>}
                    {plan.requested !== undefined && <><dt className="font-semibold">Solicitado</dt><dd className="m-0 break-all">{formatOperationValue(plan.requested)}</dd></>}
                    <dt className="font-semibold">Aprobaciones</dt><dd className="m-0">{item.approvalCount}/{item.requiredApprovals}{item.approverIds?.length ? ` (${item.approverIds.map((id) => id.slice(0, 8)).join(", ")})` : ""}</dd>
                    {view.warnings.length > 0 && <><dt className="font-semibold">Advertencias</dt><dd className="m-0"><ul className="m-0 list-disc space-y-0.5 pl-4">{view.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul></dd></>}
                    {params && Object.keys(params).length > 0 && <><dt className="font-semibold">Parámetros</dt><dd className="m-0"><pre className="m-0 max-h-40 overflow-auto whitespace-pre-wrap break-all font-mono text-[10px]">{JSON.stringify(params, null, 2)}</pre></dd></>}
                    {item.ticket && <><dt className="font-semibold">Ticket</dt><dd className="m-0">{item.ticket}</dd></>}
                    {item.justification && <><dt className="font-semibold">Justificación</dt><dd className="m-0 break-words">{item.justification}</dd></>}
                    <dt className="font-semibold">Evidencia</dt><dd className="m-0 break-all font-mono text-[10px]">{auditRef}</dd>
                    {view.resultText && <><dt className="font-semibold">Resultado</dt><dd className="m-0 break-words">{view.resultText}</dd></>}
                    {item.lastError && <><dt className="font-semibold">Último error</dt><dd className="m-0 break-words">{item.lastError}</dd></>}
                    <dt className="font-semibold">Disponible desde</dt><dd className="m-0">{formatDate(item.availableAt)}</dd>
                  </dl>
                </details>
              </td>
              <td className={table.td}>{item.serverName}</td>
              <td className={table.td}>{item.requestedByName}</td>
              <td className={table.td}><Status status={item.status} /></td>
              <td className={table.td}><span className="font-mono text-[11px]">{item.attempts}/{item.maxAttempts}</span></td>
              <td className={table.td}>{formatDate(item.createdAt)}</td>
              <td className={table.td}>{formatDate(item.finishedAt)}</td>
            </tr>;
          })}
        </tbody>
      </table>
      {loading && operations.length === 0 && <p role="status" className="p-5 text-sm text-muted">Cargando trabajos…</p>}
      {!loading && filtered.length === 0 && <EmptyState title="No hay trabajos" text="Las solicitudes de operaciones controladas y su historial aparecerán aquí." />}
    </div>
  </>;
}
