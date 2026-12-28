import { useMemo, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import type { ActionRequest, ApiToken, AuditEvent, FileChangeOperation, FileChangeRequest, OperationRequest, PublicServer, PublicUser } from "@infraops/contracts";
import { can } from "../permissions";
import { ActivityList, CreateLocalUserForm, RoleGuide, UserPolicyRow } from "../organisms";
import { EmptyState, PageHeading, SectionHeading, RequestError } from "../molecules";
import { Badge, Button, ButtonLink, Panel, Status } from "../atoms";
import { date, serverLocationLabels } from "../format";
import { formatOperationValue, interpretOperation, operationActions, operationApprovalProgress } from "../operations";
import type { ApiError } from "../api";
import { DataTable } from "primereact/datatable";
import { Column } from "primereact/column";
import { Chart } from "primereact/chart";
import type { LocalUserCreateInput, ReadinessStatus } from "../hooks";
import { cx, table } from "../ui";

const statusLabels: Record<string, string> = { pending: "Pendientes", approved: "Aprobadas", queued: "En cola", running: "En ejecución", rejected: "Rechazadas", succeeded: "Completadas", failed: "Fallidas", cancelled: "Canceladas" };
const statuses = ["pending", "approved", "queued", "running", "rejected", "succeeded", "failed", "cancelled"];
const chartOptions = { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { displayColors: false } }, scales: { x: { grid: { display: false }, ticks: { color: "#849394", font: { size: 10 } }, border: { display: false } }, y: { beginAtZero: true, ticks: { precision: 0, color: "#849394", font: { size: 10 } }, grid: { color: "#edf2ef" }, border: { display: false } } } };
const doughnutOptions = { responsive: true, maintainAspectRatio: false, cutout: "72%", plugins: { legend: { display: false }, tooltip: { displayColors: false } } };

const datatablePt = {
  wrapper: { className: "overflow-x-auto" },
  table: { className: "w-full min-w-[670px] border-collapse text-[11px]" },
  bodyRow: { className: "hover:bg-[#fbfdfc]" },
  emptyMessage: { className: "px-4 py-4 text-center text-sm text-muted" },
  paginator: {
    root: { className: "flex min-h-11 items-center justify-end gap-1 border-t border-line bg-paper px-2.5 py-1 text-[10px] text-muted" },
    pageButton: { className: "min-w-7 h-7 rounded-md px-1 text-[10px] text-[#607875] data-[p-highlight=true]:bg-brand-soft data-[p-highlight=true]:text-brand" },
    nextPageButton: { className: "min-w-7 h-7 rounded-md px-1 text-[10px] text-[#607875]" },
    prevPageButton: { className: "min-w-7 h-7 rounded-md px-1 text-[10px] text-[#607875]" },
  },
};
const columnPt = {
  headerCell: { className: "h-10 border-b border-line bg-[#f8faf9] px-4 text-left text-[10px] font-semibold text-[#75878a]" },
  bodyCell: { className: "border-b border-[#eef2f0] px-4 py-[11px] align-middle text-[#53686a]" },
  sortIcon: { className: "ml-1.5 inline-block size-2.5 text-[#9aa9a5]" },
};

const serverName = (server: PublicServer) => <div><div className="font-semibold text-ink">{server.name}</div><div className="mt-1 font-mono text-[11px] text-muted">{server.host} · {serverLocationLabels[server.location ?? "on_premise"]}</div></div>;
const serverOS = (server: PublicServer) => <span className="inline-flex items-center gap-1.5 text-[#4c6669]"><i className="size-1.5 rounded-full bg-[#549a81]" />{server.os}</span>;
const connection = (server: PublicServer) => <span className="inline-flex items-center gap-1.5 whitespace-nowrap"><span className="size-1.5 rounded-full bg-[#55a284]" />{server.connector.toUpperCase()} · {server.port}</span>;
const created = (server: PublicServer) => date(server.createdAt);
const serverAction = (server: PublicServer) => <ButtonLink variant="mini" to={`servidores/${server.id}`} aria-label={`Consultar ${server.name}`}>Consultar ↗</ButtonLink>;

export function OverviewPage({ servers, actions, pending, canReadServers, canWrite, openCreateServer }: { servers: PublicServer[]; actions: ActionRequest[]; pending: number; canReadServers: boolean; canWrite: boolean; openCreateServer: () => void; }) {
  const { successful, failed, resolved, successRate, statusCounts, trendData, statusData } = useMemo(() => {
    const counts: Record<string, number> = Object.fromEntries(statuses.map((status) => [status, 0]));
    const lastSevenDays = Array.from({ length: 7 }, (_, index) => {
      const day = new Date();
      day.setHours(0, 0, 0, 0);
      day.setDate(day.getDate() - (6 - index));
      return day;
    });
    const dayIndex = new Map(lastSevenDays.map((day, index) => [`${day.getFullYear()}-${day.getMonth()}-${day.getDate()}`, index]));
    const daily = lastSevenDays.map(() => 0);
    let resolved = 0;
    for (const item of actions) {
      if (item.status in counts) counts[item.status] = (counts[item.status] ?? 0) + 1;
      if (item.status === "succeeded" || item.status === "failed") resolved += 1;
      const day = new Date(item.createdAt);
      const index = dayIndex.get(`${day.getFullYear()}-${day.getMonth()}-${day.getDate()}`);
      if (index !== undefined) daily[index] += 1;
    }
    const successful = counts.succeeded ?? 0;
    const failed = counts.failed ?? 0;
    const statusCounts = statuses.map((status) => counts[status] ?? 0);
    return {
      successful, failed, resolved,
      successRate: resolved ? Math.round((successful / resolved) * 100) : 0,
      statusCounts,
      trendData: {
        labels: lastSevenDays.map((day) => new Intl.DateTimeFormat("es-CO", { weekday: "short", day: "numeric" }).format(day)),
        datasets: [{
          label: "Solicitudes",
          data: daily,
          borderColor: "#0b746a",
          backgroundColor: "rgba(11,116,106,.12)",
          fill: true,
          tension: .38,
          pointRadius: 3,
          pointHoverRadius: 5,
        }],
      },
      statusData: {
        labels: statuses.map((status) => statusLabels[status]),
        datasets: [{ data: statusCounts, backgroundColor: ["#e7a05f", "#4f91a0", "#d67b69", "#43a585", "#bd6557"], borderWidth: 0, hoverOffset: 5 }],
      },
    };
  }, [actions]);
  return <>
    <PageHeading eyebrow="Resumen operativo" title="Centro de operaciones" subtitle="Inventario y actividad dentro de tu alcance."
      action={canWrite ? <Button onClick={openCreateServer}>＋ Añadir servidor</Button> : undefined} />
    <section className="mb-5 flex min-h-[148px] items-center gap-7 rounded-2xl bg-gradient-to-br from-deep to-deep-2 px-8 py-7 text-[#eef8f3] shadow-[0_14px_30px_rgba(16,47,55,0.12)]">
      <div className="flex-1">
        <div className="flex items-center gap-2 text-[9px] font-bold uppercase tracking-widest text-[#95cbb7]"><span className="size-1.5 rounded-full bg-accent" />Visibilidad de infraestructura</div>
        <p className="mt-3 max-w-[590px] font-display text-[19px] leading-snug text-[#f1f6f2]">{servers.length ? `Tienes ${servers.length} servidor${servers.length === 1 ? "" : "es"} dentro de tu alcance. Consulta su estado o revisa las solicitudes pendientes.` : "Agrega un servidor para empezar a consultar el estado de la infraestructura."}</p>
      </div>
      <div className="min-w-[145px] border-l border-white/20 pl-6"><strong className="block font-display text-[34px] font-bold text-mint">{String(servers.length).padStart(2, "0")}</strong><span className="mt-1 block text-[11px] text-[#a5c0ba]">servidores registrados</span></div>
      <div className="min-w-[145px] border-l border-white/20 pl-6"><strong className="block font-display text-[34px] font-bold text-mint">{pending}</strong><span className="mt-1 block text-[11px] text-[#a5c0ba]">solicitudes pendientes</span></div>
    </section>
    <section className="mb-5 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label="Métricas de operación">
      <article className="flex min-h-[132px] items-start gap-3.5 rounded-2xl border border-line bg-paper p-5 shadow-[0_5px_18px_rgba(17,52,53,0.045)]"><span className="grid size-10 place-items-center rounded-xl bg-brand-soft text-xl text-brand">▤</span><div className="min-w-0 flex-1"><span className="text-[12px] font-medium text-muted">Servidores visibles</span><strong className="mt-2 block font-display text-[36px] font-bold leading-none text-ink">{servers.length}</strong><small className="text-[12px] text-muted">Dentro de tu alcance</small></div><Link className="ml-auto text-[19px] text-muted hover:text-brand" to="servidores" aria-label="Ver inventario">↗</Link></article>
      <article className="flex min-h-[132px] items-start gap-3.5 rounded-2xl border border-line bg-paper p-5 shadow-[0_5px_18px_rgba(17,52,53,0.045)]"><span className="grid size-10 place-items-center rounded-xl bg-[#fbf1e4] text-xl text-[#aa7036]">◷</span><div className="min-w-0 flex-1"><span className="text-[12px] font-medium text-muted">Por aprobar</span><strong className="mt-2 block font-display text-[36px] font-bold leading-none text-ink">{pending}</strong><small className="text-[12px] text-muted">Solicitudes pendientes</small></div><Link className="ml-auto text-[19px] text-muted hover:text-brand" to="aprobaciones" aria-label="Revisar aprobaciones">↗</Link></article>
      <article className="flex min-h-[132px] items-start gap-3.5 rounded-2xl border border-line bg-paper p-5 shadow-[0_5px_18px_rgba(17,52,53,0.045)]"><span className="grid size-10 place-items-center rounded-xl bg-[#e9f5ed] text-xl text-[#36846c]">✓</span><div className="min-w-0 flex-1"><span className="text-[12px] font-medium text-muted">Completadas</span><strong className="mt-2 block font-display text-[36px] font-bold leading-none text-ink">{successful}</strong><small className="text-[12px] text-muted">Operaciones exitosas</small></div><span className="ml-auto rounded-xl bg-brand-soft px-2 py-1 text-[10px] text-brand">{resolved ? `${successRate}% éxito` : "Sin datos"}</span></article>
      <article className="flex min-h-[132px] items-start gap-3.5 rounded-2xl border border-line bg-paper p-5 shadow-[0_5px_18px_rgba(17,52,53,0.045)]"><span className="grid size-10 place-items-center rounded-xl bg-[#fbefeb] text-xl text-[#b75f4f]">↗</span><div className="min-w-0 flex-1"><span className="text-[12px] font-medium text-muted">Actividad total</span><strong className="mt-2 block font-display text-[36px] font-bold leading-none text-ink">{actions.length}</strong><small className="text-[12px] text-muted">Solicitudes registradas</small></div><span className="ml-auto rounded-xl bg-brand-soft px-2 py-1 text-[10px] text-brand">{failed} fallidas</span></article>
    </section>
    <section className="mb-8 grid grid-cols-1 gap-3 xl:grid-cols-[minmax(0,1.65fr)_minmax(255px,1fr)]" aria-label="Tendencias de operación">
      <article className="rounded-2xl border border-line bg-paper p-6 shadow-[0_5px_18px_rgba(17,52,53,0.045)]">
        <div className="flex items-start justify-between gap-3"><div><span className="text-[10px] font-bold uppercase tracking-widest text-brand">Últimos 7 días</span><h2 className="my-1.5 font-display text-[22px] font-bold tracking-tight text-ink">Actividad de solicitudes</h2><p className="m-0 text-sm text-muted">Volumen diario de cambios y operaciones.</p></div><span className="font-display text-2xl font-bold text-ink">{actions.length}<small className="ml-1 text-[10px] font-normal text-muted">total</small></span></div>
        <div className="mt-6 h-[245px]"><Chart type="line" data={trendData} options={chartOptions} className="h-full w-full" ariaLabel="Solicitudes por día durante los últimos siete días" /></div>
      </article>
      <article className="flex flex-col rounded-2xl border border-line bg-paper p-6 shadow-[0_5px_18px_rgba(17,52,53,0.045)]">
        <div><span className="text-[10px] font-bold uppercase tracking-widest text-brand">Estado actual</span><h2 className="my-1.5 font-display text-[22px] font-bold tracking-tight text-ink">Distribución de actividad</h2><p className="m-0 text-sm text-muted">Solicitudes por estado.</p></div>
        <div className="relative mx-auto my-6 h-[220px] w-[min(220px,100%)]">
          <Chart type="doughnut" data={statusData} options={doughnutOptions} className="h-full w-full" ariaLabel="Distribución de solicitudes por estado" />
          <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center"><strong className="font-display text-[34px] font-bold leading-none text-ink">{actions.length}</strong><span className="mt-1.5 text-[12px] text-muted">solicitudes</span></div>
        </div>
        <div className="mt-auto grid grid-cols-2 gap-2.5">{statuses.map((status, index) => <span key={status} className="flex items-center gap-1.5 text-[12px] text-muted"><i className={`size-2 rounded-full ${["bg-[#e7a05f]", "bg-[#4f91a0]", "bg-[#d67b69]", "bg-[#43a585]", "bg-[#bd6557]"][index]}`} />{statusLabels[status]}<b className="ml-auto pl-2 text-[13px] font-bold text-ink">{statusCounts[index]}</b></span>)}</div>
      </article>
    </section>
    {canReadServers && <>
      <SectionHeading title="Servidores" subtitle="Acceso según tu rol y alcance asignado." action={<ButtonLink variant="text" to="servidores">Ver inventario <span aria-hidden="true">↗</span></ButtonLink>} />
      <div className="mb-8">
        {servers.length
          ? <div className="overflow-x-auto rounded-2xl border border-line bg-paper shadow-[0_5px_18px_rgba(17,52,53,0.035)]"><DataTable value={servers} dataKey="id" paginator={servers.length > 5} rows={5} rowsPerPageOptions={[5, 10, 20]} sortField="createdAt" sortOrder={-1} emptyMessage="No hay servidores dentro de tu alcance." stripedRows pt={datatablePt} aria-label="Servidores del inventario">
              <Column header="Servidor" body={serverName} sortable sortField="name" pt={columnPt} />
              <Column header="Sistema" body={serverOS} sortable sortField="os" pt={columnPt} />
              <Column header="Conexión" body={connection} sortable sortField="connector" pt={columnPt} />
              <Column header="Alta" body={created} sortable sortField="createdAt" pt={columnPt} />
              <Column header="" body={serverAction} pt={columnPt} />
            </DataTable></div>
          : <EmptyState title="Aún no hay servidores" text="Agrega el primer equipo para consultar su estado." action={canWrite ? <Button onClick={openCreateServer}>Añadir servidor</Button> : null} />}
      </div>
    </>}
    <SectionHeading title="Actividad reciente" subtitle="Solicitudes y cambios recientes." action={<ButtonLink variant="text" to="aprobaciones">Ver actividad <span aria-hidden="true">↗</span></ButtonLink>} />
    <ActivityList actions={actions.slice(0, 4)} />
  </>;
}

export function ServersPage({ servers, canWrite, openCreateServer }: { servers: PublicServer[]; canWrite: boolean; openCreateServer: () => void; }) {
  return <>
    <PageHeading eyebrow="Inventario" title="Servidores" subtitle={canWrite ? "Registra hosts propios, EC2 o Azure VM por IP o DNS." : "Para añadir servidores, solicita permiso de escritura y alcance general al administrador."} action={canWrite ? <Button onClick={openCreateServer}>＋ Añadir servidor</Button> : undefined} />
    <div className="mb-4 flex items-center justify-between text-[12px] text-muted"><span>{servers.length} servidores</span><span className="text-muted">SSH con huella verificada · WinRM sobre TLS</span></div>
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
      {servers.map((server) => (
        <Link className="min-h-[160px] rounded-2xl border border-line bg-paper p-5 shadow-[0_5px_18px_rgba(17,52,53,0.035)] transition hover:-translate-y-0.5 hover:border-mint hover:shadow-[0_12px_26px_rgba(17,52,53,0.1)]" key={server.id} to={server.id}>
          <div className="flex items-start justify-between gap-3">
            <div><h3 className="mb-1 font-display text-[19px] font-bold tracking-tight text-ink">{server.name}</h3><span className="mt-1 font-mono text-[12px] text-muted">{server.host} · {serverLocationLabels[server.location ?? "on_premise"]}</span></div>
            <span className="rounded-md bg-brand-soft px-2 py-1.5 text-[11px] capitalize text-brand">{server.os}</span>
          </div>
          <div className="mt-6 flex items-center justify-between border-t border-line pt-3 text-[12px] text-muted"><span>{server.connector.toUpperCase()} · {server.port}</span><b className="font-semibold text-brand">Consultar estado ↗</b></div>
        </Link>
      ))}
    </div>
    {!servers.length && <EmptyState title="El inventario está vacío" text="Registra una IP o nombre DNS para conectar un servidor." action={canWrite ? <Button onClick={openCreateServer}>Añadir servidor</Button> : null} />}
  </>;
}

function fileChangeLabel(item: FileChangeRequest) {
  try {
    const params = JSON.parse(item.paramsJson) as { path?: string; destination?: string; shareName?: string };
    const detail = params.shareName
      ? `${params.shareName} · ${params.path ?? ""}`
      : params.destination
        ? `${params.path ?? ""} → ${params.destination}`
        : params.path;
    return detail ? `${item.operation} · ${detail}` : item.operation;
  } catch {
    return item.operation;
  }
}

function canDecideFileChange(user: PublicUser, operation: FileChangeOperation) {
  const permission = operation === "create_folder" || operation === "write_text_file" || operation === "copy_path" || operation === "move_path" || operation === "delete_path"
    ? "servers:files:write"
    : "servers:shares:manage";
  return can(user, permission);
}

export function ActionsPage({ actions, fileChanges, operations, pending, canApprove, user, decideAction, decideFileChange, decideOperation, cancelOperation, retryOperation }: {
  actions: ActionRequest[];
  fileChanges: FileChangeRequest[];
  operations: OperationRequest[];
  pending: number;
  canApprove: boolean;
  user: PublicUser;
  decideAction: (id: string, approve: boolean) => Promise<void>;
  decideFileChange: (id: string, approve: boolean) => Promise<void>;
  decideOperation: (id: string, approve: boolean) => Promise<void>;
  cancelOperation: (id: string) => Promise<void>;
  retryOperation: (id: string) => Promise<void>;
}) {
  const [decisionId, setDecisionId] = useState<string | null>(null);
  const canRequestOperation = can(user, "actions:request");
  const partialOperations = operations.filter((item) => operationApprovalProgress(item).partial);
  async function decide(id: string, approve: boolean) {
    setDecisionId(id);
    try { await decideAction(id, approve); }
    finally { setDecisionId(null); }
  }
  async function decideFile(id: string, approve: boolean) {
    setDecisionId(id);
    try { await decideFileChange(id, approve); }
    finally { setDecisionId(null); }
  }
  async function decideOp(id: string, approve: boolean) {
    setDecisionId(id);
    try { await decideOperation(id, approve); }
    finally { setDecisionId(null); }
  }
  async function cancelOp(id: string) {
    setDecisionId(id);
    try { await cancelOperation(id); }
    finally { setDecisionId(null); }
  }
  async function retryOp(id: string) {
    setDecisionId(id);
    try { await retryOperation(id); }
    finally { setDecisionId(null); }
  }
  return <>
    <PageHeading eyebrow="Control de cambios" title="Aprobaciones" subtitle="Cada cambio requiere una segunda persona autorizada." action={<Badge tone="warn">{pending ? `${pending} pendiente${pending === 1 ? "" : "s"}` : "Sin pendientes"}</Badge>} />
    <div className={table.wrap}><table className={table.root}>
      <thead><tr><th className={table.th}>Solicitud</th><th className={table.th}>Servidor</th><th className={table.th}>Solicitó</th><th className={table.th}>Estado</th><th className={table.th}>Fecha</th><th className={table.th} /></tr></thead>
      <tbody>{actions.map((item) => <tr key={item.id}>
        <td className={table.td}><div className="font-semibold text-ink">{item.action} · {item.serviceName}</div><div className="mt-1 font-mono text-[11px] text-muted">Solicitud {item.id.slice(0, 8)}</div></td>
        <td className={table.td}>{item.serverName}</td><td className={table.td}>{item.requestedByName}</td>
        <td className={table.td}><Status status={item.status} /></td><td className={table.td}>{date(item.createdAt)}</td>
        <td className={table.td}>{item.status === "pending" && canApprove && item.requestedBy !== user.id
          ? <div className="flex gap-1.5"><Button variant="mini" disabled={decisionId !== null} onClick={() => decide(item.id, true)}>{decisionId === item.id ? "Procesando…" : "Aprobar"}</Button><Button variant="mini" disabled={decisionId !== null} onClick={() => decide(item.id, false)}>Rechazar</Button></div>
          : item.result}</td>
      </tr>)}</tbody>
    </table>{!actions.length && <EmptyState title="No hay solicitudes" text="Las solicitudes de cambio aparecerán aquí." />}</div>
    <div className="mt-8">
      <h2 className="mb-3 font-display text-xl font-bold tracking-tight text-ink">Archivos y permisos</h2>
      <div className={table.wrap}><table className={table.root}>
        <thead><tr><th className={table.th}>Solicitud</th><th className={table.th}>Servidor</th><th className={table.th}>Solicitó</th><th className={table.th}>Estado</th><th className={table.th}>Fecha</th><th className={table.th} /></tr></thead>
        <tbody>{fileChanges.map((item) => <tr key={item.id}>
          <td className={table.td}><div className="font-semibold text-ink">{fileChangeLabel(item)}</div><div className="mt-1 font-mono text-[11px] text-muted">Solicitud {item.id.slice(0, 8)}</div></td>
          <td className={table.td}>{item.serverName}</td><td className={table.td}>{item.requestedByName}</td>
          <td className={table.td}><Status status={item.status} /></td><td className={table.td}>{date(item.createdAt)}</td>
          <td className={table.td}>{item.status === "pending" && item.requestedBy !== user.id && canDecideFileChange(user, item.operation)
            ? <div className="flex gap-1.5"><Button variant="mini" disabled={decisionId !== null} onClick={() => decideFile(item.id, true)}>{decisionId === item.id ? "Procesando…" : "Aprobar"}</Button><Button variant="mini" disabled={decisionId !== null} onClick={() => decideFile(item.id, false)}>Rechazar</Button></div>
            : item.result}</td>
        </tr>)}</tbody>
      </table>{!fileChanges.length && <EmptyState title="No hay solicitudes de archivos" text="Los cambios de carpetas y permisos aparecerán aquí." />}</div>
    </div>
    <div className="mt-8">
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <h2 className="m-0 font-display text-xl font-bold tracking-tight text-ink">Operaciones controladas</h2>
        {partialOperations.length > 0 && <Badge tone="warn" role="status">{partialOperations.length} con aprobación parcial</Badge>}
      </div>
      {partialOperations.length > 0 && <div role="status" className="mb-3 rounded-lg border border-[#f0d0c1] bg-[#fff7f3] px-3 py-2 text-[12px] text-[#8a4b2a]">
        Hay {partialOperations.length === 1 ? "una operación pendiente" : `${partialOperations.length} operaciones pendientes`} de aprobaciones adicionales. Cada operación crítica requiere aprobadores distintos antes de ejecutarse.
      </div>}
      <div className={table.wrap}><table className={table.root}>
        <thead><tr><th className={table.th}>Operación</th><th className={table.th}>Servidor</th><th className={table.th}>Solicitó</th><th className={table.th}>Estado</th><th className={table.th}>Fecha</th><th className={table.th} /></tr></thead>
        <tbody>{operations.map((item) => {
          const view = interpretOperation(item);
          const approval = operationApprovalProgress(item);
          const allowed = operationActions(item, user.id, { canApprove, canRequest: canRequestOperation });
          return <tr key={item.id}>
            <td className={table.td}><div className="font-semibold text-ink">{view.summary}</div><div className="mt-1 font-mono text-[11px] text-muted">{item.operationId} · {item.id.slice(0, 8)}</div>
              {(item.ticket || item.justification || item.breakGlass) && <div className="mt-1 max-w-[320px] break-words text-[11px] text-muted">
                {item.breakGlass && <span className="mr-1 font-semibold text-[#b66339]">Break-glass</span>}
                {item.ticket && <span className="font-medium text-ink">Ticket {item.ticket}</span>}
                {item.ticket && item.justification ? " · " : ""}
                {item.justification}
              </div>}
              {(view.plan.target || view.plan.before !== undefined || view.plan.requested !== undefined || view.warnings.length > 0 || item.status === "pending") && <details className="mt-1 text-[11px] text-muted">
                <summary className="cursor-pointer font-semibold text-brand">Ver plan</summary>
                <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-2 gap-y-0.5 rounded-lg bg-brand-soft p-2">
                  {view.plan.target && <><dt className="font-semibold">Recurso</dt><dd className="m-0 break-all">{view.plan.target}</dd></>}
                  {view.plan.before !== undefined && <><dt className="font-semibold">Antes</dt><dd className="m-0 break-all">{formatOperationValue(view.plan.before)}</dd></>}
                  {view.plan.requested !== undefined && <><dt className="font-semibold">Solicitado</dt><dd className="m-0 break-all">{formatOperationValue(view.plan.requested)}</dd></>}
                  <dt className="font-semibold">Aprobaciones</dt><dd className="m-0">{approval.approvalCount}/{approval.requiredApprovals}{approval.partial ? ` · ${approval.remaining === 1 ? "falta 1 aprobación" : `faltan ${approval.remaining} aprobaciones`}` : ""}</dd>
                  {view.warnings.length > 0 && <><dt className="font-semibold">Advertencias</dt><dd className="m-0"><ul className="m-0 list-disc space-y-0.5 pl-4">{view.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul></dd></>}
                </dl>
              </details>}
            </td>
            <td className={table.td}>{item.serverName}</td><td className={table.td}>{item.requestedByName}</td>
            <td className={table.td}><div className="flex flex-col items-start gap-1"><Status status={item.status} />{approval.partial && <Badge tone="warn" role="status" className="max-w-[240px] whitespace-normal text-left">{approval.label}</Badge>}</div></td><td className={table.td}>{date(item.createdAt)}</td>
            <td className={table.td}>{item.status === "pending" || item.status === "queued"
              ? <div className="flex flex-wrap items-center gap-1.5">
                {allowed.approve && <>
                  <Button variant="mini" disabled={decisionId !== null} onClick={() => decideOp(item.id, true)}>{decisionId === item.id ? "Procesando…" : "Aprobar"}</Button>
                  <Button variant="mini" disabled={decisionId !== null} onClick={() => decideOp(item.id, false)}>Rechazar</Button>
                </>}
                {item.status === "pending" && item.approverIds?.includes(user.id) && <span className="text-[11px] font-semibold text-[#3f6da8]">Ya aprobaste</span>}
                {allowed.cancel && <Button variant="outline" disabled={decisionId !== null} onClick={() => cancelOp(item.id)}>{decisionId === item.id ? "Procesando…" : allowed.cancelLabel}</Button>}
                {item.status === "queued" && <span className="text-[11px] font-semibold text-[#3f6da8]">En cola</span>}
              </div>
              : allowed.retry
                ? <div className="flex flex-wrap items-center gap-2">
                  <Button variant="outline" disabled={decisionId !== null} onClick={() => retryOp(item.id)}>{decisionId === item.id ? "Procesando…" : "Reintentar"}</Button>
                  <span className="text-[11px] text-muted">{view.resultText}</span>
                </div>
                : view.resultText}</td>
          </tr>;
        })}</tbody>
      </table>{!operations.length && <EmptyState title="No hay operaciones controladas" text="Las solicitudes de firewall, tareas, sysctl y systemd aparecerán aquí." />}</div>
    </div>
  </>;
}

export function UsersPage({ users, servers, canWrite, editor, savePolicy, createUser }: { users: PublicUser[]; servers: Pick<PublicServer, "id" | "name">[]; canWrite: boolean; editor: PublicUser; savePolicy: (event: FormEvent<HTMLFormElement>, user: PublicUser) => void; createUser: (input: LocalUserCreateInput) => Promise<void>; }) {
  const [showCreate, setShowCreate] = useState(false);
  return <>
    <PageHeading eyebrow="Identidad y alcance" title="Usuarios y roles" subtitle="El rol define capacidades; el alcance limita los servidores visibles."
      action={canWrite ? <Button variant="outline" onClick={() => setShowCreate((value) => !value)}>{showCreate ? "Cerrar formulario" : "Agregar usuario local"}</Button> : undefined} />
    <RoleGuide />
    {showCreate && canWrite && <CreateLocalUserForm servers={servers} editor={editor} onCancel={() => setShowCreate(false)} onCreate={async (input) => { await createUser(input); setShowCreate(false); }} />}
    <div className={table.wrap}><table className="min-w-[850px] w-full border-collapse text-[13px]">
      <thead><tr><th className={table.th}>Persona</th><th className={table.th}>Origen</th><th className={table.th}>Rol</th><th className={table.th}>Alcance y excepciones</th><th className={table.th} /></tr></thead>
      <tbody>{users.map((item) => <UserPolicyRow key={item.id} user={item} servers={servers} editor={editor} editable={canWrite} onSave={savePolicy} />)}</tbody>
    </table>{!users.length && <EmptyState title="Los usuarios aparecen al iniciar sesión" text="Agrega un usuario local con el botón superior o conecta el proveedor SSO para cargar las cuentas corporativas." />}</div>
  </>;
}

export function AuditPage({ audit }: { audit: AuditEvent[]; }) {
  return <>
    <PageHeading eyebrow="Trazabilidad" title="Auditoría" subtitle="Registro de autenticación, cambios de política y operaciones." />
    <div className={table.wrap}><table className="w-full min-w-[900px] table-fixed border-collapse text-[13px]">
      <thead><tr><th className={`${table.th} w-[16%]`}>Evento</th><th className={`${table.th} w-[19%]`}>Usuario</th><th className={`${table.th} w-[21%]`}>Objetivo</th><th className={`${table.th} w-[29%]`}>Detalles</th><th className={`${table.th} w-[15%]`}>Fecha</th></tr></thead>
      <tbody>{audit.map((item) => <tr key={item.id}>
        <td className={cx(table.td, "align-top")}><b className="font-semibold">{item.eventType}</b></td>
        <td className={cx(table.td, "align-top")}>{item.displayName || "Sistema"}<div className="mt-1 font-mono text-[11px] text-muted">{item.email}</div></td>
        <td className={cx(table.td, "align-top")}>{item.targetType} {item.targetId}</td>
        <td className={cx(table.td, "align-top")}><code className="block break-words rounded-md bg-brand-soft px-2 py-1.5 text-[11px] whitespace-pre-wrap text-[#42616a]">{item.detailsJson}</code></td>
        <td className={cx(table.td, "align-top")}>{date(item.createdAt)}</td>
      </tr>)}</tbody>
    </table></div>
  </>;
}

export function AccessPage({ tokens, tokenStatus, tokenError, retryTokens, copy, createToken, revokeToken, readiness }: {
  tokens: ApiToken[];
  tokenStatus: "loading" | "ready" | "error";
  tokenError?: ApiError;
  retryTokens: () => void;
  copy: (value: string) => Promise<void>;
  createToken: () => Promise<void>;
  revokeToken: (id: string) => Promise<void>;
  readiness: { status: ReadinessStatus; checkedAt: Date | null; checking: boolean; retry: () => Promise<void> };
}) {
  const readinessMessage = readiness.checking
    ? "Comprobando disponibilidad…"
    : readiness.status === "ready" ? "Disponible: PostgreSQL responde."
      : readiness.status === "unavailable" ? "No disponible: PostgreSQL no responde."
        : readiness.status === "error" ? "No se pudo comprobar la disponibilidad." : "Comprobando disponibilidad…";
  const lastChecked = readiness.checkedAt
    ? `Última comprobación: ${new Intl.DateTimeFormat("es-CO", { dateStyle: "medium", timeStyle: "short" }).format(readiness.checkedAt)}`
    : "Primera comprobación en curso.";
  const readinessDot = readiness.status === "ready" ? "bg-[#7ed4a6]" : readiness.status === "unavailable" || readiness.status === "error" ? "bg-[#ed9585]" : "bg-[#d3b46d]";
  return <>
    <PageHeading eyebrow="Integración" title="Acceso MCP" subtitle="Conecta clientes de IA con un token personal protegido por HTTPS." />
    <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-[minmax(300px,0.9fr)_minmax(350px,1.1fr)]">
      <Panel className="bg-gradient-to-br from-deep to-deep-2 text-[#edf7f2]">
        <span className="grid size-9 place-items-center rounded-md border border-mint/30 text-lg text-mint">⌘</span>
        <h2 className="mb-1.5 mt-4 font-display text-[23px] font-bold">Endpoint remoto</h2>
        <p className="mb-4 text-[12px] text-[#adc2bc]">Usa esta dirección en el cliente MCP de tu empresa.</p>
        <div className="flex items-center justify-between rounded-md border border-mint/20 bg-black/25 px-3 py-2"><code className="break-all font-mono text-[12px] text-mint">{location.origin}/mcp</code><button className="px-2 py-1 text-mint" onClick={() => copy(`${location.origin}/mcp`)}>⧉</button></div>
        <section className="mt-4 grid gap-3.5 rounded-[10px] border border-mint/20 bg-black/25 p-3.5" aria-label="Disponibilidad de PostgreSQL" aria-busy={readiness.checking}>
          <div className="flex items-start gap-3"><span className={`mt-1 size-2 shrink-0 rounded-full ${readinessDot}`} aria-hidden="true" /><div><strong className="text-[12px] text-[#e4f3ec]">PostgreSQL</strong><p className="mt-1 text-[12px] leading-relaxed text-[#c1d5cd]" role="status" aria-live="polite" aria-atomic="true">{readinessMessage}</p></div></div>
          <div className="flex items-center justify-between gap-3"><small className="text-[11px] leading-relaxed text-[#afc7be]">{lastChecked}</small><button type="button" className="min-h-[38px] rounded-md border border-mint/30 px-2.5 py-1.5 text-[11px] font-semibold text-[#e8f4ee] hover:bg-mint/10 disabled:cursor-wait disabled:opacity-65" onClick={readiness.retry} disabled={readiness.checking || readiness.status === "loading"} aria-label="Comprobar disponibilidad de PostgreSQL">{readiness.checking || readiness.status === "loading" ? "Comprobando…" : readiness.status === "ready" ? "Comprobar ahora" : "Reintentar"}</button></div>
        </section>
        <div className="mt-5"><span className="text-[9px] font-bold uppercase tracking-widest text-[#8fb6a9]">Herramientas disponibles</span><ul className="mt-3 list-none p-0">{[["servers.list", "Inventario según permisos"], ["servers.health", "Estado y métricas"], ["services.list", "Servicios del host"], ["services.request_action", "Solicitudes con aprobación"], ["actions.list", "Seguimiento de operaciones"]].map(([name, detail]) => <li key={name} className="border-t border-mint/10 py-2"><code className="block font-mono text-[12px] text-[#d5ede2]">{name}</code><small className="mt-1 block text-[12px] text-[#9dbbb0]">{detail}</small></li>)}</ul></div>
      </Panel>
      <Panel>
        <SectionHeading title="Tokens personales" subtitle="Se muestran una sola vez al crearlos." action={<Button variant="text" onClick={createToken} disabled={tokenStatus !== "ready"}>＋ Crear token</Button>} />
        {tokenStatus === "loading"
          ? <p role="status" className="text-sm text-muted">Cargando tokens personales…</p>
          : tokenStatus === "error" && tokenError
            ? <RequestError error={tokenError} retry={retryTokens} />
            : <div className="border-t border-line">{tokens.map((token) => <div className="flex items-center gap-3 border-b border-line py-3" key={token.id}><div className="min-w-0 flex-1"><strong className="block text-[13px] text-ink">{token.label}</strong><small className="text-[11px] text-muted">Creado {date(token.createdAt)} · Último uso {date(token.lastUsedAt)}</small></div><span className="font-mono text-[10px] text-muted">io_••••••</span><button className="cursor-pointer border-0 bg-transparent text-[10px] text-[#b75e48]" onClick={() => revokeToken(token.id)}>Revocar</button></div>)}</div>}
        <div className="mt-4 flex gap-2.5 rounded-lg bg-brand-soft px-3 py-3.5 text-[#528071]"><span>◇</span><p className="m-0 text-[12px] leading-relaxed text-[#67817d]">Guarda el token en el gestor de secretos de tu empresa. No lo pegues en conversaciones con la IA.</p></div>
      </Panel>
    </div>
  </>;
}
