import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import type { ActionRequest, ApiToken, AuditEvent, PublicServer, PublicUser } from "@infraops/contracts";
import { ActivityList } from "../organisms/ActivityList";
import { RoleGuide, UserPolicyRow } from "../organisms/UserPolicyTable";
import { EmptyState } from "../molecules/EmptyState";
import { PageHeading, SectionHeading } from "../molecules/Headings";
import { Status } from "../atoms/Status";
import { date, serverLocationLabels } from "../format";
import { DataTable } from "primereact/datatable";
import { Column } from "primereact/column";
import { Chart } from "primereact/chart";

export function OverviewPage({ servers, actions, pending, canReadServers, canWrite, openCreateServer }: { servers: PublicServer[]; actions: ActionRequest[]; pending: number; canReadServers: boolean; canWrite: boolean; openCreateServer: () => void; }) {
  const successful = actions.filter((item) => item.status === "succeeded").length;
  const failed = actions.filter((item) => item.status === "failed").length;
  const resolved = successful + failed;
  const successRate = resolved ? Math.round((successful / resolved) * 100) : 0;
  const statusLabels: Record<string, string> = { pending: "Pendientes", approved: "Aprobadas", rejected: "Rechazadas", succeeded: "Completadas", failed: "Fallidas" };
  const statuses = ["pending", "approved", "rejected", "succeeded", "failed"];
  const statusCounts = statuses.map((status) => actions.filter((item) => item.status === status).length);
  const lastSevenDays = Array.from({ length: 7 }, (_, index) => {
    const day = new Date();
    day.setHours(0, 0, 0, 0);
    day.setDate(day.getDate() - (6 - index));
    return day;
  });
  const trendData = {
    labels: lastSevenDays.map((day) => new Intl.DateTimeFormat("es-CO", { weekday: "short", day: "numeric" }).format(day)),
    datasets: [{
      label: "Solicitudes",
      data: lastSevenDays.map((day) => actions.filter((item) => {
        const created = new Date(item.createdAt);
        return created.getFullYear() === day.getFullYear() && created.getMonth() === day.getMonth() && created.getDate() === day.getDate();
      }).length),
      borderColor: "#0b746a",
      backgroundColor: "rgba(11,116,106,.12)",
      fill: true,
      tension: .38,
      pointRadius: 3,
      pointHoverRadius: 5,
    }],
  };
  const statusData = {
    labels: statuses.map((status) => statusLabels[status]),
    datasets: [{ data: statusCounts, backgroundColor: ["#e7a05f", "#4f91a0", "#d67b69", "#43a585", "#bd6557"], borderWidth: 0, hoverOffset: 5 }],
  };
  const chartOptions = { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { displayColors: false } }, scales: { x: { grid: { display: false }, ticks: { color: "#849394", font: { size: 10 } }, border: { display: false } }, y: { beginAtZero: true, ticks: { precision: 0, color: "#849394", font: { size: 10 } }, grid: { color: "#edf2ef" }, border: { display: false } } } };
  const doughnutOptions = { responsive: true, maintainAspectRatio: false, cutout: "72%", plugins: { legend: { display: false }, tooltip: { displayColors: false } } };
  const serverName = (server: PublicServer) => <div><div className="server-name">{server.name}</div><div className="server-host">{server.host} · {serverLocationLabels[server.location ?? "on_premise"]}</div></div>;
  const serverOS = (server: PublicServer) => <span className="system-badge"><i />{server.os}</span>;
  const connection = (server: PublicServer) => <span className="connection-cell"><span className="connection-dot" />{server.connector.toUpperCase()} · {server.port}</span>;
  const created = (server: PublicServer) => date(server.createdAt);
  const serverAction = (server: PublicServer) => <Link className="mini-button" to={`servidores/${server.id}`} aria-label={`Consultar ${server.name}`}>Consultar ↗</Link>;
  return <>
    <div className="page-heading"><div><span className="eyebrow">RESUMEN OPERATIVO</span><h1>Centro de operaciones</h1><p className="muted">Inventario y actividad dentro de tu alcance.</p></div>{canWrite && <button className="button primary" onClick={openCreateServer}>＋ Añadir servidor</button>}</div>
    <section className="overview-strip"><div className="overview-copy"><div className="signal"><i />VISIBILIDAD DE INFRAESTRUCTURA</div><p>{servers.length ? `Tienes ${servers.length} servidor${servers.length === 1 ? "" : "es"} dentro de tu alcance. Consulta su estado o revisa las solicitudes pendientes.` : "Agrega un servidor para empezar a consultar el estado de la infraestructura."}</p></div><div className="overview-stat"><strong>{String(servers.length).padStart(2, "0")}</strong><span>servidores registrados</span></div><div className="overview-stat"><strong>{pending}</strong><span>solicitudes pendientes</span></div></section>
    <section className="dashboard-metrics mb-7 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label="Métricas de operación">
      <article className="metric-card"><span className="metric-icon teal">▤</span><div><span>Servidores visibles</span><strong>{servers.length}</strong><small>Dentro de tu alcance</small></div><Link to="servidores" aria-label="Ver inventario">↗</Link></article>
      <article className="metric-card"><span className="metric-icon amber">◷</span><div><span>Por aprobar</span><strong>{pending}</strong><small>Solicitudes pendientes</small></div><Link to="aprobaciones" aria-label="Revisar aprobaciones">↗</Link></article>
      <article className="metric-card"><span className="metric-icon green">✓</span><div><span>Completadas</span><strong>{successful}</strong><small>Operaciones exitosas</small></div><span className="metric-trend">{resolved ? `${successRate}% éxito` : "Sin datos"}</span></article>
      <article className="metric-card"><span className="metric-icon coral">↗</span><div><span>Actividad total</span><strong>{actions.length}</strong><small>Solicitudes registradas</small></div><span className="metric-trend">{failed} fallidas</span></article>
    </section>
    <section className="analytics-grid mb-8 grid grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1.65fr)_minmax(255px,1fr)]" aria-label="Tendencias de operación">
      <article className="analytics-card trend-card"><div className="analytics-heading"><div><span className="eyebrow">ÚLTIMOS 7 DÍAS</span><h2>Actividad de solicitudes</h2><p>Volumen diario de cambios y operaciones.</p></div><span className="chart-total">{actions.length}<small> total</small></span></div><div className="chart-area"><Chart type="line" data={trendData} options={chartOptions} ariaLabel="Solicitudes por día durante los últimos siete días" /></div></article>
      <article className="analytics-card status-card"><div className="analytics-heading"><div><span className="eyebrow">ESTADO ACTUAL</span><h2>Distribución de actividad</h2><p>Solicitudes por estado.</p></div></div><div className="status-chart"><Chart type="doughnut" data={statusData} options={doughnutOptions} ariaLabel="Distribución de solicitudes por estado" /><div className="chart-center"><strong>{actions.length}</strong><span>solicitudes</span></div></div><div className="chart-legend">{statuses.map((status, index) => <span key={status}><i className={`legend-dot legend-${status}`} />{statusLabels[status]}<b>{statusCounts[index]}</b></span>)}</div></article>
    </section>
    {canReadServers && <><SectionHeading title="Servidores" subtitle="Acceso según tu rol y alcance asignado." action={<Link className="text-button" to="servidores">Ver inventario <span aria-hidden="true">↗</span></Link>} />
      <div className="table-wrap overview-table">{servers.length ? <DataTable value={servers} dataKey="id" paginator={servers.length > 5} rows={5} rowsPerPageOptions={[5, 10, 20]} sortField="createdAt" sortOrder={-1} emptyMessage="No hay servidores dentro de tu alcance." responsiveLayout="scroll" stripedRows className="infra-datatable" aria-label="Servidores del inventario">
        <Column header="Servidor" body={serverName} sortable sortField="name" />
        <Column header="Sistema" body={serverOS} sortable sortField="os" />
        <Column header="Conexión" body={connection} sortable sortField="connector" />
        <Column header="Alta" body={created} sortable sortField="createdAt" />
        <Column header="" body={serverAction} />
      </DataTable> : <EmptyState title="Aún no hay servidores" text="Agrega el primer equipo para consultar su estado." action={canWrite ? <button className="button primary" onClick={openCreateServer}>Añadir servidor</button> : null} />}</div></>}
    <SectionHeading title="Actividad reciente" subtitle="Solicitudes y cambios recientes." action={<Link className="text-button" to="aprobaciones">Ver actividad <span aria-hidden="true">↗</span></Link>} /><ActivityList actions={actions.slice(0, 4)} />
  </>;
}

export function ServersPage({ servers, canWrite, openCreateServer }: { servers: PublicServer[]; canWrite: boolean; openCreateServer: () => void; }) {
  return <><PageHeading eyebrow="INVENTARIO" title="Servidores" subtitle={canWrite ? "Registra hosts propios, EC2 o Azure VM por IP o DNS." : "Para añadir servidores, solicita permiso de escritura y alcance general al administrador."} action={canWrite ? <button className="button primary" onClick={openCreateServer}>＋ Añadir servidor</button> : null} /><div className="filter-row"><span>{servers.length} servidores</span><span className="filter-note">SSH con huella verificada · WinRM sobre TLS</span></div><div className="server-grid">{servers.map((server) => <Link className="server-card" key={server.id} to={server.id}><div className="card-top"><div><h3>{server.name}</h3><span className="server-host">{server.host} · {serverLocationLabels[server.location ?? "on_premise"]}</span></div><span className="os-label">{server.os}</span></div><div className="card-bottom"><span>{server.connector.toUpperCase()} · {server.port}</span><b>Consultar estado ↗</b></div></Link>)}</div>{!servers.length && <EmptyState title="El inventario está vacío" text="Registra una IP o nombre DNS para conectar un servidor." action={canWrite ? <button className="button primary" onClick={openCreateServer}>Añadir servidor</button> : null} />}</>;
}

export function ActionsPage({ actions, pending, canApprove, user, decideAction }: { actions: ActionRequest[]; pending: number; canApprove: boolean; user: PublicUser; decideAction: (id: string, approve: boolean) => Promise<void>; }) {
  const [decisionId, setDecisionId] = useState<string | null>(null);
  async function decide(id: string, approve: boolean) {
    setDecisionId(id);
    try { await decideAction(id, approve); }
    finally { setDecisionId(null); }
  }
  return <><PageHeading eyebrow="CONTROL DE CAMBIOS" title="Aprobaciones" subtitle="Cada cambio requiere una segunda persona autorizada." action={<span className="pending-indicator">{pending ? `${pending} pendiente${pending === 1 ? "" : "s"}` : "Sin pendientes"}</span>} /><div className="table-wrap action-table"><table><thead><tr><th>Solicitud</th><th>Servidor</th><th>Solicitó</th><th>Estado</th><th>Fecha</th><th /></tr></thead><tbody>{actions.map((item) => <tr key={item.id}><td><div className="server-name">{item.action} · {item.serviceName}</div><div className="server-host">Solicitud {item.id.slice(0, 8)}</div></td><td>{item.serverName}</td><td>{item.requestedByName}</td><td><Status status={item.status} /></td><td>{date(item.createdAt)}</td><td>{item.status === "pending" && canApprove && item.requestedBy !== user.id ? <div className="row-actions"><button className="mini-button" disabled={decisionId !== null} onClick={() => decide(item.id, true)}>{decisionId === item.id ? "Procesando…" : "Aprobar"}</button><button className="mini-button" disabled={decisionId !== null} onClick={() => decide(item.id, false)}>Rechazar</button></div> : item.result}</td></tr>)}</tbody></table>{!actions.length && <EmptyState title="No hay solicitudes" text="Las solicitudes de cambio aparecerán aquí." />}</div></>;
}

export function UsersPage({ users, servers, canWrite, editor, savePolicy }: { users: PublicUser[]; servers: Pick<PublicServer, "id" | "name">[]; canWrite: boolean; editor: PublicUser; savePolicy: (event: FormEvent<HTMLFormElement>, user: PublicUser) => void; }) {
  return <><PageHeading eyebrow="IDENTIDAD Y ALCANCE" title="Usuarios y roles" subtitle="El rol define capacidades; el alcance limita los servidores visibles." /><RoleGuide /><div className="table-wrap user-table"><table><thead><tr><th>Persona</th><th>Origen</th><th>Rol</th><th>Alcance y excepciones</th><th /></tr></thead><tbody>{users.map((item) => <UserPolicyRow key={item.id} user={item} servers={servers} editor={editor} editable={canWrite} onSave={savePolicy} />)}</tbody></table>{!users.length && <EmptyState title="Los usuarios aparecen al iniciar sesión" text="Conecta el proveedor SSO para cargar las cuentas corporativas." />}</div></>;
}

export function AuditPage({ audit }: { audit: AuditEvent[]; }) {
  return <><PageHeading eyebrow="TRAZABILIDAD" title="Auditoría" subtitle="Registro de autenticación, cambios de política y operaciones." /><div className="table-wrap audit-table"><table><thead><tr><th>Evento</th><th>Usuario</th><th>Objetivo</th><th>Detalles</th><th>Fecha</th></tr></thead><tbody>{audit.map((item) => <tr key={item.id}><td><b>{item.eventType}</b></td><td>{item.displayName || "Sistema"}<div className="server-host">{item.email}</div></td><td>{item.targetType} {item.targetId}</td><td><code className="audit-details">{item.detailsJson}</code></td><td>{date(item.createdAt)}</td></tr>)}</tbody></table></div></>;
}

export function AccessPage({ tokens, copy, createToken, revokeToken }: { tokens: ApiToken[]; copy: (value: string) => Promise<void>; createToken: () => Promise<void>; revokeToken: (id: string) => Promise<void>; }) {
  return <><PageHeading eyebrow="INTEGRACIÓN" title="Acceso MCP" subtitle="Conecta clientes de IA con un token personal protegido por HTTPS." /><div className="access-layout"><section className="endpoint-panel"><span className="endpoint-icon">⌘</span><h2>Endpoint remoto</h2><p>Usa esta dirección en el cliente MCP de tu empresa.</p><div className="endpoint-value"><code>{location.origin}/mcp</code><button className="copy-button" onClick={() => copy(`${location.origin}/mcp`)}>⧉</button></div><div className="tool-list"><span>Herramientas disponibles</span><ul>{[["servers.list", "Inventario según permisos"], ["servers.health", "Estado y métricas"], ["services.list", "Servicios del host"], ["services.request_action", "Solicitudes con aprobación"], ["actions.list", "Seguimiento de operaciones"]].map(([name, detail]) => <li key={name}><code>{name}</code><small>{detail}</small></li>)}</ul></div></section><section className="token-panel"><SectionHeading title="Tokens personales" subtitle="Se muestran una sola vez al crearlos." action={<button className="text-button" onClick={createToken}>＋ Crear token</button>} /><div className="token-list">{tokens.map((token) => <div className="token-row" key={token.id}><div className="token-key"><strong>{token.label}</strong><small>Creado {date(token.createdAt)} · Último uso {date(token.lastUsedAt)}</small></div><span className="token-prefix">io_••••••</span><button className="revoke-token" onClick={() => revokeToken(token.id)}>Revocar</button></div>)}</div><div className="security-note"><span>◇</span><p>Guarda el token en el gestor de secretos de tu empresa. No lo pegues en conversaciones con la IA.</p></div></section></div></>;
}
