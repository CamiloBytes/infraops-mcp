import { lazy, Suspense } from "react";
import type { PublicServer, PublicUser, ServiceAction } from "@infraops/contracts";
import { useServerDetails } from "../hooks";
import { PageHeading, RequestError, ServiceRow } from "../molecules";
import { ServerOperations, ServerOperationsHistory, WebPagePublisher } from "../organisms";
import { Button, Panel } from "../atoms";
import { can } from "../permissions";
import { serverLocationLabels } from "../format";

const ServerTerminal = lazy(() => import("../organisms/ServerTerminal").then((module) => ({ default: module.ServerTerminal })));

export function ServerDetailsPage({ server, user, onExpired, onEdit, onDelete, onRequest }: {
  server: PublicServer;
  user: PublicUser;
  onExpired: () => void;
  onEdit: () => void;
  onDelete: () => void;
  onRequest: (name: string, action: ServiceAction) => void;
}) {
  const details = useServerDetails(server, user, onExpired);
  return <>
    <PageHeading backTo="/servidores" backLabel="Volver al inventario" eyebrow="Inventario" title={server.name} subtitle={`${serverLocationLabels[server.location ?? "on_premise"]} · ${server.host} · ${server.os} · ${server.connector.toUpperCase()}:${server.port}`} />
    {can(user, "servers:read") && can(user, "servers:connect") && <Panel className="flex flex-wrap items-center justify-between gap-4">
      <div><h2 className="mb-1 font-display text-[22px] font-bold tracking-tight text-ink">Conexión al host</h2><p className="m-0 text-[13px] text-muted">Comprueba el acceso configurado antes de solicitar operaciones.</p></div>
      <Button disabled={details.checking} onClick={details.checkConnection}>{details.checking ? "Comprobando conexión…" : "Comprobar conexión"}</Button>
      {details.connection && <p role="status" className="w-full text-[13px] text-muted">{details.connection.message}</p>}
      {details.connectionError && <div className="w-full"><RequestError error={details.connectionError} retry={details.checkConnection} /></div>}
    </Panel>}
    {details.canOpenTerminal && <Panel>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-4">
        <div><h2 className="mb-1 font-display text-[22px] font-bold tracking-tight text-ink">Terminal del servidor</h2><p className="m-0 text-[13px] text-muted">Accede por SSH con el usuario remoto configurado. La apertura y el cierre quedan auditados.</p></div>
        {!details.terminalOpen && <Button disabled={!details.connection?.connected} onClick={details.openTerminal}>Abrir terminal</Button>}
      </div>
      {!details.connection?.connected && <p className="mb-3 rounded-lg bg-brand-soft px-3.5 py-3 text-[13px] text-muted">Comprueba la conexión del host para habilitar la terminal.</p>}
      {details.terminalOpen && <Suspense fallback={<p role="status" className="text-sm text-muted">Preparando terminal…</p>}><ServerTerminal serverId={server.id} onClose={details.closeTerminal} /></Suspense>}
    </Panel>}
    {details.canReadHealth && <Panel>
      <h2 className="mb-4 font-display text-[22px] font-bold tracking-tight text-ink">Salud del servidor</h2>
      {details.health.status === "loading" && <p role="status" className="text-sm text-muted">Consultando métricas…</p>}
      {details.health.status === "error" && <RequestError error={details.health.error} retry={details.refreshHealth} />}
      {details.health.status === "ready" && <>
        <div className="mb-4 grid grid-cols-2 gap-3 xl:grid-cols-4">
          {Object.entries({ CPU: details.health.data.serverHealth.cpuLoad, Memoria: details.health.data.serverHealth.memory, Disco: details.health.data.serverHealth.disk, "Tiempo activo": details.health.data.serverHealth.uptime }).map(([label, value]) => <div className="min-h-[92px] rounded-xl bg-brand-soft p-4" key={label}><span className="block text-[11px] text-muted">{label}</span><strong className="mt-2.5 block break-words font-display text-[17px] font-semibold text-ink">{value}</strong></div>)}
        </div>
        <Button variant="outline" onClick={details.refreshHealth}>Actualizar salud</Button>
      </>}
    </Panel>}
    {details.canReadServices && <Panel>
      <h2 className="mb-4 font-display text-[22px] font-bold tracking-tight text-ink">Servicios</h2>
      {details.services.status === "loading" && <p role="status" className="text-sm text-muted">Consultando servicios…</p>}
      {details.services.status === "error" && <RequestError error={details.services.error} retry={details.refreshServices} />}
      {details.services.status === "ready" && <>
        <div className="max-h-[380px] overflow-y-auto rounded-[10px] border border-line">
          {details.services.data.services.length ? details.services.data.services.map((service) => <ServiceRow key={service.name} service={service} canRequest={can(user, "actions:request")} onRequest={onRequest} />) : <p className="px-3.5 py-3 text-sm text-muted">El servidor no devolvió servicios.</p>}
        </div>
        <Button variant="outline" className="mt-4" onClick={details.refreshServices}>Actualizar servicios</Button>
      </>}
    </Panel>}
    <ServerOperations server={server} user={user} onExpired={onExpired} />
    <WebPagePublisher server={server} user={user} onExpired={onExpired} />
    <ServerOperationsHistory serverId={server.id} onExpired={onExpired} />
    {can(user, "servers:write") && <div className="mt-5 flex justify-end gap-2.5 border-t border-line pt-5">
      <Button onClick={onEdit}>Editar servidor</Button>
      <Button variant="danger" onClick={onDelete}>Eliminar servidor</Button>
    </div>}
  </>;
}
