import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import type { ConnectionCheck, HealthSnapshot, PublicServer, PublicUser, ServiceAction, ServiceInfo } from "@infraops/contracts";
import { ApiError, gql } from "../api";
import { useQuery } from "../hooks/useQuery";
import { PageHeading } from "../molecules/Headings";
import { RequestError } from "../molecules/RequestError";
import { ServiceRow } from "../molecules/ServiceRow";
import { can } from "../permissions";
import { serverLocationLabels } from "../format";

const healthQuery = `query($id: ID!) { serverHealth(id: $id) { hostname os uptime cpuLoad memory disk } }`;
const servicesQuery = `query($id: ID!) { services(serverId: $id) { name state description } }`;
const connectionQuery = `query($id: ID!) { checkServerConnection(serverId: $id) { connected message } }`;
const ServerTerminal = lazy(() => import("../organisms/ServerTerminal").then((module) => ({ default: module.ServerTerminal })));

export function ServerDetailsPage({ server, user, onExpired, onEdit, onDelete, onRequest }: {
  server: PublicServer;
  user: PublicUser;
  onExpired: () => void;
  onEdit: () => void;
  onDelete: () => void;
  onRequest: (name: string, action: ServiceAction) => void;
}) {
  const [healthRevision, setHealthRevision] = useState(0);
  const [servicesRevision, setServicesRevision] = useState(0);
  const [checking, setChecking] = useState(false);
  const [connection, setConnection] = useState<ConnectionCheck>();
  const [connectionError, setConnectionError] = useState<ApiError>();
  const [terminalOpen, setTerminalOpen] = useState(false);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => {
    controller.current?.abort();
    setChecking(false);
    setConnection(undefined);
    setConnectionError(undefined);
    setTerminalOpen(false);
    return () => controller.current?.abort();
  }, [server.id]);
  const canReadHealth = can(user, "servers:health");
  const canReadServices = can(user, "services:read");
  const canOpenTerminal = server.connector === "ssh" && (user.role === "root" || user.role === "admin")
    && can(user, "servers:terminal") && can(user, "servers:read") && can(user, "servers:connect");
  const health = useQuery<{ serverHealth: HealthSnapshot }>(healthQuery, canReadHealth, healthRevision, onExpired, server.id);
  const services = useQuery<{ services: ServiceInfo[] }>(servicesQuery, canReadServices, servicesRevision, onExpired, server.id);
  const refreshHealth = () => setHealthRevision((value) => value + 1);
  const refreshServices = () => setServicesRevision((value) => value + 1);

  async function checkConnection() {
    controller.current?.abort();
    const operation = new AbortController();
    controller.current = operation;
    setChecking(true);
    setConnection(undefined);
    setConnectionError(undefined);
    setTerminalOpen(false);
    try {
      const result = await gql<{ checkServerConnection: ConnectionCheck }>(connectionQuery, { id: server.id }, operation.signal);
      if (!operation.signal.aborted) setConnection(result.checkServerConnection);
    } catch (error) {
      if (operation.signal.aborted) return;
      if (error instanceof ApiError && error.code === "UNAUTHENTICATED") onExpired();
      else setConnectionError(error instanceof ApiError ? error : new ApiError("No se pudo comprobar la conexión.", "UNAVAILABLE"));
    } finally {
      if (!operation.signal.aborted) setChecking(false);
    }
  }

  return <>
    <Link className="detail-back" to="..">← Volver al inventario</Link>
    <PageHeading eyebrow="INVENTARIO" title={server.name} subtitle={`${serverLocationLabels[server.location ?? "on_premise"]} · ${server.host} · ${server.os} · ${server.connector.toUpperCase()}:${server.port}`} />
    {can(user, "servers:read") && can(user, "servers:connect") && <section className="server-detail-panel connection-panel">
      <div className="connection-panel-copy">
        <h2>Conexión al host</h2>
        <p>Comprueba el acceso configurado antes de solicitar operaciones.</p>
      </div>
      <button className="button primary" disabled={checking} onClick={checkConnection}>
        {checking ? "Comprobando conexión…" : "Comprobar conexión"}
      </button>
      {connection && <p role="status">{connection.message}</p>}
      {connectionError && <RequestError error={connectionError} retry={checkConnection} />}
    </section>}
    {canOpenTerminal && <section className="server-detail-panel terminal-panel">
      <div className="terminal-panel-heading flex flex-wrap items-center justify-between gap-4">
        <div><h2>Terminal del servidor</h2><p>Accede por SSH con el usuario remoto configurado. La apertura y el cierre quedan auditados.</p></div>
        {!terminalOpen && <button className="button primary" type="button" disabled={!connection?.connected} onClick={() => setTerminalOpen(true)}>Abrir terminal</button>}
      </div>
      {!connection?.connected && <p className="terminal-hint">Comprueba la conexión del host para habilitar la terminal.</p>}
      {terminalOpen && <Suspense fallback={<p role="status">Preparando terminal…</p>}>
        <ServerTerminal serverId={server.id} onClose={() => setTerminalOpen(false)} />
      </Suspense>}
    </section>}
    {canReadHealth && <section className="server-detail-panel detail-content">
      <h2>Salud del servidor</h2>
      {health.status === "loading" && <p role="status">Consultando métricas…</p>}
      {health.status === "error" && <RequestError error={health.error} retry={refreshHealth} />}
      {health.status === "ready" && <>
        <div className="metric-grid">
          {Object.entries({
            CPU: health.data.serverHealth.cpuLoad,
            Memoria: health.data.serverHealth.memory,
            Disco: health.data.serverHealth.disk,
            "Tiempo activo": health.data.serverHealth.uptime,
          }).map(([label, value]) => <div className="metric" key={label}><span>{label}</span><strong>{value}</strong></div>)}
        </div>
        <button className="button outline" onClick={refreshHealth}>Actualizar salud</button>
      </>}
    </section>}
    {canReadServices && <section className="server-detail-panel service-panel">
      <h2>Servicios</h2>
      {services.status === "loading" && <p role="status">Consultando servicios…</p>}
      {services.status === "error" && <RequestError error={services.error} retry={refreshServices} />}
      {services.status === "ready" && <>
        <div className="services-list">
          {services.data.services.length ? services.data.services.map((service) => <ServiceRow
            key={service.name} service={service} canRequest={can(user, "actions:request")} onRequest={onRequest}
          />) : <p>El servidor no devolvió servicios.</p>}
        </div>
        <button className="button outline" onClick={refreshServices}>Actualizar servicios</button>
      </>}
    </section>}
    {can(user, "servers:write") && <div className="server-detail-actions">
      <button className="button primary" onClick={onEdit}>Editar servidor</button>
      <button className="button danger" onClick={onDelete}>Eliminar servidor</button>
    </div>}
  </>;
}
