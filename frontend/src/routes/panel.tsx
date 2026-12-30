import { useEffect } from "react";
import { Link, Outlet, useLocation, useNavigate, useOutletContext, useParams } from "react-router-dom";
import type { AuditEvent, CloudInstance } from "@infraops/contracts";
import { useApprovals, useInventory, useMcpAccess, useQuery, useReadiness, useRevision, useUserPolicies, cloudInventoryQuery } from "../hooks";
import { EmptyState, QueryPage, RequestError } from "../molecules";
import { ServerFormModal, CloudRequests } from "../organisms";
import { usePanel } from "../pages/Dashboard";
import { AccessPage, ActionsPage, AuditPage, OverviewPage, ServersPage, UsersPage } from "../pages/DashboardPages";
import { ServerDetailsPage } from "../pages/ServerDetailsPage";
import { can } from "../permissions";
import { Button } from "../atoms";

type Inventory = ReturnType<typeof useInventory>;
type InventoryContext = ReturnType<typeof usePanel> & { inventory: Inventory };

const auditQuery = "query { audit(limit: 100) { id eventType targetType targetId detailsJson createdAt email displayName } }";

function InventoryForm({ inventory }: { inventory: Inventory }) {
  if (!inventory.form) return null;
  return <ServerFormModal form={inventory.form} setForm={inventory.setForm} saving={inventory.saving} error={inventory.error} onSubmit={inventory.save} onClose={() => inventory.setForm(null)} />;
}

export function OverviewRoute() {
  const { user, feedback } = usePanel();
  const canReadServers = can(user, "servers:read");
  const inventory = useInventory(canReadServers, feedback);
  const approvals = useApprovals(true, feedback);
  const servers = inventory.result.status === "ready" ? inventory.result.data.servers : [];
  const actions = approvals.result.status === "ready" ? approvals.result.data.actions : [];
  const operations = approvals.result.status === "ready" ? approvals.result.data.operations : [];
  return <>
    {inventory.result.status === "error" && <RequestError error={inventory.result.error} retry={inventory.refresh} />}
    {approvals.result.status === "error" && <RequestError error={approvals.result.error} retry={approvals.refresh} />}
    <OverviewPage servers={servers} actions={actions} pending={[...actions, ...operations].filter((item) => item.status === "pending").length}
      canReadServers={canReadServers} canWrite={can(user, "servers:write") && user.allowedServerIds === null}
      openCreateServer={inventory.openCreate} />
    <InventoryForm inventory={inventory} />
  </>;
}

export function InventoryLayout() {
  const panel = usePanel();
  const inventory = useInventory(true, panel.feedback);
  const { key } = useLocation();
  const { setForm } = inventory;
  useEffect(() => setForm(null), [key, setForm]);
  return <>
    <Outlet context={{ ...panel, inventory } satisfies InventoryContext} />
    <InventoryForm inventory={inventory} />
  </>;
}

export function InventoryRoute() {
  const { user, inventory } = useOutletContext<InventoryContext>();
  return <QueryPage result={inventory.result} retry={inventory.refresh}>
    {({ servers }) => <ServersPage servers={servers} canWrite={can(user, "servers:write") && user.allowedServerIds === null}
      openCreateServer={inventory.openCreate} />}
  </QueryPage>;
}

export function ServerRoute() {
  const { user, inventory, feedback } = useOutletContext<InventoryContext>();
  const { id } = useParams<"id">();
  const navigate = useNavigate();
  const { request } = useApprovals(false, feedback);
  return <QueryPage result={inventory.result} retry={inventory.refresh}>
    {({ servers }) => {
      const server = servers.find((item) => item.id === id);
      if (!server) return <EmptyState title="Servidor no disponible" text="El servidor no está en tu inventario autorizado."
        action={<Link to="..">Volver al inventario</Link>} />;
      return <ServerDetailsPage key={`${server.id}:${server.host}:${server.port}:${server.connector}:${inventory.revision}`}
        server={server} user={user} onExpired={feedback.onExpired} onEdit={() => inventory.openEdit(server)}
        onDelete={async () => {
          if (await inventory.remove(server)) await navigate("..", { replace: true });
        }}
        onRequest={(name, action) => request(server.id, name, action)} />;
    }}
  </QueryPage>;
}

export function ApprovalsRoute() {
  const { user, feedback } = usePanel();
  const approvals = useApprovals(true, feedback);
  return <><QueryPage result={approvals.result} retry={approvals.refresh}>
    {({ actions, fileChanges, operations }) => <ActionsPage actions={actions} fileChanges={fileChanges} operations={operations}
      pending={[...actions, ...operations].filter((item) => item.status === "pending").length}
      canApprove={can(user, "actions:approve")} user={user} decideAction={approvals.decide} decideFileChange={approvals.decideFileChange} decideOperation={approvals.decideOperation} cancelOperation={approvals.cancelOperation} retryOperation={approvals.retryOperation} />}
  </QueryPage><CloudRequests user={user} feedback={feedback} /></>;
}

export function UsersRoute() {
  const { user, feedback, refreshSession } = usePanel();
  const users = useUserPolicies(true, user.id, refreshSession, feedback);
  const inventory = useInventory(can(user, "servers:read"), feedback);
  const [scopeRevision, refreshScopes] = useRevision(["cloud"]);
  const cloud = useQuery<{ cloudInstances: CloudInstance[] }>(cloudInventoryQuery, can(user, "cloud:read"), scopeRevision, feedback.onExpired);
  const { result } = inventory;
  return <QueryPage result={users.result} retry={users.refresh}>
    {(data) => <>
      <UsersPage users={data.users} servers={[
        ...(result.status === "ready" ? result.data.servers : []),
        ...(cloud.status === "ready" ? cloud.data.cloudInstances.map((instance) => ({ id: instance.id, name: `${instance.provider.toUpperCase()} · ${instance.name}` })) : []),
      ]}
        canWrite={can(user, "users:write") && result.status === "ready" && (!can(user, "cloud:read") || cloud.status === "ready")} editor={user} savePolicy={users.save} createUser={users.createUser} />
      {result.status === "error" && <RequestError error={result.error} retry={inventory.refresh} />}
      {cloud.status === "error" && <RequestError error={cloud.error} retry={refreshScopes} />}
    </>}
  </QueryPage>;
}

export function AuditRoute() {
  const { feedback } = usePanel();
  const [revision, refresh] = useRevision(["audit"]);
  const result = useQuery<{ audit: AuditEvent[] }>(auditQuery, true, revision, feedback.onExpired);
  return <QueryPage result={result} retry={refresh}>
    {({ audit }) => <AuditPage audit={audit} />}
  </QueryPage>;
}

export function AccessRoute() {
  const { feedback } = usePanel();
  const access = useMcpAccess(true, feedback);
  const readiness = useReadiness();
  const tokenStatus = access.result.status === "ready" ? "ready" : access.result.status === "error" ? "error" : "loading";
  return <>
    <AccessPage
      tokens={access.result.status === "ready" ? access.result.data.apiTokens : []}
      tokenStatus={tokenStatus}
      tokenError={access.result.status === "error" ? access.result.error : undefined}
      retryTokens={access.refresh}
      copy={access.copy}
      createToken={access.create}
      revokeToken={access.revoke}
      readiness={readiness}
    />
    {access.token && <div className="fixed inset-0 z-30 grid place-items-center overflow-auto bg-[rgba(13,33,36,0.53)] p-3.5 backdrop-blur-sm">
      <section className="w-[min(570px,100%)] rounded-2xl border border-line bg-paper p-7 shadow-[0_30px_100px_rgba(9,29,34,0.34)]">
        <div className="mb-4 flex items-center justify-between">
          <div><span className="text-[10px] font-bold uppercase tracking-widest text-brand">Token MCP</span><h2 className="m-0 font-display text-2xl font-bold text-ink">Token creado</h2></div>
          <button type="button" className="grid size-9 place-items-center rounded-full bg-bg text-xl text-muted" onClick={access.closeToken} aria-label="Cerrar">×</button>
        </div>
        <p className="text-[13px] leading-relaxed text-muted">Cópialo ahora y guárdalo en un gestor de secretos. InfraOps no volverá a mostrarlo.</p>
        <div className="flex items-center gap-2 rounded-md border border-line bg-brand-soft px-3 py-2.5"><code className="flex-1 break-all font-mono text-[11px] text-brand">{access.token}</code><button type="button" className="cursor-pointer border-0 bg-transparent text-brand" onClick={() => access.copy(access.token)}>Copiar</button></div>
        <div className="mt-5 flex justify-end border-t border-line pt-4"><Button variant="primary" onClick={access.closeToken}>Listo</Button></div>
      </section>
    </div>}
  </>;
}

export function NotFoundRoute() {
  return <EmptyState title="Página no encontrada" text="Elige una página del panel en el menú."
    action={<Link to="/">Ir al resumen</Link>} />;
}
