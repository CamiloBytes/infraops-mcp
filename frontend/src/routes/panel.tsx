import { useEffect } from "react";
import { Link, Outlet, useLocation, useNavigate, useOutletContext, useParams } from "react-router-dom";
import type { AuditEvent, CloudInstance } from "@infraops/contracts";
import { useApprovals } from "../hooks/useApprovals";
import { useInventory } from "../hooks/useInventory";
import { useMcpAccess } from "../hooks/useMcpAccess";
import { useQuery } from "../hooks/useQuery";
import { useRevision } from "../hooks/useRevision";
import { useUserPolicies } from "../hooks/useUserPolicies";
import { EmptyState } from "../molecules/EmptyState";
import { QueryPage } from "../molecules/QueryPage";
import { RequestError } from "../molecules/RequestError";
import { ServerFormModal } from "../organisms/ServerFormModal";
import { usePanel } from "../pages/Dashboard";
import { AccessPage, ActionsPage, AuditPage, OverviewPage, ServersPage, UsersPage } from "../pages/DashboardPages";
import { ServerDetailsPage } from "../pages/ServerDetailsPage";
import { can } from "../permissions";
import { CloudRequests } from "../organisms/CloudRequests";
import { cloudInventoryQuery } from "../hooks/useCloudInventory";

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
  return <>
    {inventory.result.status === "error" && <RequestError error={inventory.result.error} retry={inventory.refresh} />}
    {approvals.result.status === "error" && <RequestError error={approvals.result.error} retry={approvals.refresh} />}
    <OverviewPage servers={servers} actions={actions} pending={actions.filter((action) => action.status === "pending").length}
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
    {({ actions }) => <ActionsPage actions={actions} pending={actions.filter((action) => action.status === "pending").length}
      canApprove={can(user, "actions:approve")} user={user} decideAction={approvals.decide} />}
  </QueryPage><CloudRequests user={user} feedback={feedback} /></>;
}

export function UsersRoute() {
  const { user, feedback, refreshSession } = usePanel();
  const users = useUserPolicies(true, user.id, refreshSession, feedback);
  const inventory = useInventory(can(user, "servers:read"), feedback);
  const [scopeRevision, refreshScopes] = useRevision();
  const cloud = useQuery<{ cloudInstances: CloudInstance[] }>(cloudInventoryQuery, can(user, "cloud:read"), scopeRevision, feedback.onExpired);
  const { result } = inventory;
  return <QueryPage result={users.result} retry={users.refresh}>
    {(data) => <>
      <UsersPage users={data.users} servers={[
        ...(result.status === "ready" ? result.data.servers : []),
        ...(cloud.status === "ready" ? cloud.data.cloudInstances.map((instance) => ({ id: instance.id, name: `${instance.provider.toUpperCase()} · ${instance.name}` })) : []),
      ]}
        canWrite={can(user, "users:write") && result.status === "ready" && (!can(user, "cloud:read") || cloud.status === "ready")} editor={user} savePolicy={users.save} />
      {result.status === "error" && <RequestError error={result.error} retry={inventory.refresh} />}
      {cloud.status === "error" && <RequestError error={cloud.error} retry={refreshScopes} />}
    </>}
  </QueryPage>;
}

export function AuditRoute() {
  const { feedback } = usePanel();
  const [revision, refresh] = useRevision();
  const result = useQuery<{ audit: AuditEvent[] }>(auditQuery, true, revision, feedback.onExpired);
  return <QueryPage result={result} retry={refresh}>
    {({ audit }) => <AuditPage audit={audit} />}
  </QueryPage>;
}

export function AccessRoute() {
  const { feedback } = usePanel();
  const access = useMcpAccess(true, feedback);
  return <>
    <QueryPage result={access.result} retry={access.refresh}>
      {({ apiTokens }) => <AccessPage tokens={apiTokens} copy={access.copy} createToken={access.create} revokeToken={access.revoke} />}
    </QueryPage>
    {access.token && <div className="modal-backdrop">
      <section className="modal token-modal">
        <div className="modal-header">
          <div><span className="eyebrow">TOKEN MCP</span><h2>Token creado</h2></div>
          <button className="icon-button" onClick={access.closeToken}>×</button>
        </div>
        <p>Cópialo ahora y guárdalo en un gestor de secretos. InfraOps no volverá a mostrarlo.</p>
        <div className="token-reveal"><code>{access.token}</code><button className="copy-button" onClick={() => access.copy(access.token)}>Copiar</button></div>
        <div className="modal-actions"><button className="button primary" onClick={access.closeToken}>Listo</button></div>
      </section>
    </div>}
  </>;
}

export function NotFoundRoute() {
  return <EmptyState title="Página no encontrada" text="Elige una página del panel en el menú."
    action={<Link to="/">Ir al resumen</Link>} />;
}
