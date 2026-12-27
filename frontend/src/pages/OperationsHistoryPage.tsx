import { useCallback, useEffect, useMemo, useState } from "react";
import type { OperationRequest, OperationStatus } from "@infraops/contracts";
import { ApiError, request } from "../api";
import { Badge, Button, Select, Status } from "../atoms";
import { EmptyState, PageHeading } from "../molecules";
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

function parsePlan(item: OperationRequest): { summary?: string; target?: string; before?: unknown; requested?: unknown } {
  try {
    return JSON.parse(item.planJson) as { summary?: string; target?: string; before?: unknown; requested?: unknown };
  } catch {
    return {};
  }
}

function operationTitle(item: OperationRequest): string {
  return parsePlan(item).summary ?? item.operationId;
}

function operationResult(item: OperationRequest): string {
  if (!item.result) return "";
  try {
    const result = JSON.parse(item.result) as { error?: string; rollback?: string; verified?: boolean };
    if (result.error) return `${result.error}${result.rollback && result.rollback !== "not_needed" ? ` · rollback: ${result.rollback}` : ""}`;
    if (result.verified) return "Verificado";
    return item.result;
  } catch {
    return item.result;
  }
}

function formatDate(value: string | null): string {
  if (!value) return "—";
  try {
    return new Intl.DateTimeFormat("es-CO", { dateStyle: "short", timeStyle: "medium" }).format(new Date(value));
  } catch {
    return value;
  }
}

function formatValue(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "boolean") return value ? "sí" : "no";
  return String(value);
}

export function OperationsHistoryPage() {
  const { feedback } = usePanel();
  const [operations, setOperations] = useState<OperationRequest[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [statusFilter, setStatusFilter] = useState<OperationStatus | "all">("all");
  const [reloadKey, setReloadKey] = useState(0);

  const reload = useCallback(() => setReloadKey((value) => value + 1), []);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError("");
    request<{ operations: OperationRequest[] }>("/api/operations", { signal: controller.signal }).then((data) => {
      if (!controller.signal.aborted) setOperations(data.operations);
    }).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.code === "UNAUTHENTICATED") feedback.onExpired();
      else setError(failure instanceof Error ? failure.message : "No se pudo cargar el historial de trabajos.");
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [feedback, reloadKey]);

  const filtered = useMemo(
    () => operations.filter((item) => statusFilter === "all" || item.status === statusFilter),
    [operations, statusFilter],
  );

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
            const plan = parsePlan(item);
            const detail = operationResult(item);
            return <tr key={item.id}>
              <td className={table.td}>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-semibold text-ink">{operationTitle(item)}</span>
                  {item.breakGlass && <Badge tone="warn">Break-glass</Badge>}
                </div>
                <div className="mt-1 font-mono text-[11px] text-muted">{item.operationId} · {item.id.slice(0, 8)}</div>
                <details className="mt-2 text-[11px] text-muted">
                  <summary className="cursor-pointer font-semibold text-brand">Ver detalle</summary>
                  <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-2 gap-y-1 rounded-lg bg-brand-soft p-2.5">
                    {plan.target && <><dt className="font-semibold">Objetivo</dt><dd className="m-0 break-all">{plan.target}</dd></>}
                    {plan.before !== undefined && <><dt className="font-semibold">Antes</dt><dd className="m-0 break-all">{formatValue(plan.before)}</dd></>}
                    {plan.requested !== undefined && <><dt className="font-semibold">Solicitado</dt><dd className="m-0 break-all">{formatValue(plan.requested)}</dd></>}
                    {item.ticket && <><dt className="font-semibold">Ticket</dt><dd className="m-0">{item.ticket}</dd></>}
                    {item.justification && <><dt className="font-semibold">Justificación</dt><dd className="m-0 break-words">{item.justification}</dd></>}
                    {detail && <><dt className="font-semibold">Resultado</dt><dd className="m-0 break-words">{detail}</dd></>}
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
