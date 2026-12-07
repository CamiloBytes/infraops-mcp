import type { CloudAction, CloudInstance } from "@infraops/contracts";
import { useState } from "react";
import { Link } from "react-router-dom";
import { usePanel } from "./Dashboard";
import { useCloudInventory } from "../hooks/useCloudInventory";
import { CloudDiscovery } from "../organisms/CloudDiscovery";
import { PageHeading } from "../molecules/Headings";
import { QueryPage } from "../molecules/QueryPage";
import { can } from "../permissions";
import { date } from "../format";
import { useCloudConnectionForm } from "../hooks/useCloudConnectionForm";
import { CloudConnectionForm } from "../organisms/CloudConnectionForm";

function InstanceActions({ instance, cloud, canRequest }: {
  instance: CloudInstance; cloud: ReturnType<typeof useCloudInventory>; canRequest: boolean;
}) {
  const [action, setAction] = useState<CloudAction>("start");
  const [pendingAction, setPendingAction] = useState<"refresh" | "request" | null>(null);
  async function run(kind: "refresh" | "request", operation: () => Promise<void>) {
    setPendingAction(kind);
    try { await operation(); }
    finally { setPendingAction(null); }
  }
  return <div className="row-actions">
    <button className="mini-button" disabled={cloud.busy || pendingAction !== null} onClick={() => run("refresh", () => cloud.refreshInstance(instance.id))}>{pendingAction === "refresh" ? "Actualizando…" : "Actualizar estado"}</button>
    {canRequest && <>
      <select aria-label={`Acción sobre ${instance.name}`} value={action} onChange={(event) => setAction(event.target.value as CloudAction)}>
        <option value="start">Encender</option>
        <option value="stop">{instance.provider === "azure" ? "Detener y desasignar" : "Apagar"}</option>
        <option value="restart">Reiniciar instancia</option>
      </select>
      <button className="mini-button" disabled={cloud.busy || pendingAction !== null} onClick={() => run("request", () => cloud.request(instance, action))}>{pendingAction === "request" ? "Enviando…" : "Solicitar"}</button>
    </>}
  </div>;
}

export function CloudPage() {
  const { user, feedback } = usePanel();
  const canDiscover = can(user, "cloud:discover") && user.allowedServerIds === null;
  const cloud = useCloudInventory(canDiscover, feedback);
  const connectionForm = useCloudConnectionForm(feedback, (connection) => {
    cloud.selectConnection(connection.id);
    cloud.refresh();
  });
  const canConfigure = canDiscover && can(user, "cloud:configure");
  return <>
    <PageHeading eyebrow="INFRAESTRUCTURA CLOUD" title="AWS y Azure" subtitle="Instancias importadas y operaciones con aprobación."
      action={canConfigure ? <button className="button primary" onClick={connectionForm.show}>Añadir conexión</button> : undefined} />
    {can(user, "servers:read") && <p className="mb-5 max-w-3xl text-sm leading-6 text-slate-600">Para registrar una máquina por SSH o WinRM usa Servidores → Añadir servidor.{" "}
      <Link to="/servidores">Añadir servidor por IP</Link>
    </p>}
    {connectionForm.open && <CloudConnectionForm saving={connectionForm.saving} error={connectionForm.error} onSave={connectionForm.save} onClose={connectionForm.close} />}
    {canDiscover && <CloudDiscovery cloud={cloud} canImport={can(user, "cloud:import")} />}
    <section className="cloud-section cloud-panel space-y-4">
      <h2>Instancias importadas</h2>
      <p>Las acciones afectan a toda la instancia. En Azure, apagar detiene y desasigna la VM. Los servicios del sistema se gestionan desde Servidores por SSH o WinRM.</p>
      <QueryPage result={cloud.result} retry={cloud.refresh}>
        {({ cloudInstances }) => <div className="table-wrap"><table>
          <thead><tr><th>Instancia</th><th>Proveedor y región</th><th>Último estado consultado</th><th>Acciones</th></tr></thead>
          <tbody>{cloudInstances.map((instance) => <tr key={instance.id}>
            <td><strong>{instance.name}</strong><div className="server-host">{instance.resourceId}</div><small>{instance.scopeId}</small></td>
            <td>{instance.provider.toUpperCase()} · {instance.region}</td>
            <td>{instance.state}<div>{date(instance.syncedAt)}</div></td>
            <td><InstanceActions instance={instance} cloud={cloud} canRequest={can(user, "cloud:request")} /></td>
          </tr>)}</tbody>
        </table>{!cloudInstances.length && <p className="cloud-empty">No hay instancias importadas en tu alcance.</p>}</div>}
      </QueryPage>
    </section>
  </>;
}
