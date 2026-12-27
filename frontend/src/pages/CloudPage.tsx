import type { CloudAction, CloudInstance } from "@infraops/contracts";
import { useState } from "react";
import { Link } from "react-router-dom";
import { usePanel } from "./Dashboard";
import { useCloudInventory, useCloudConnectionForm } from "../hooks";
import { CloudDiscovery, CloudConnectionForm } from "../organisms";
import { PageHeading, QueryPage } from "../molecules";
import { Button, Panel, Select } from "../atoms";
import { can } from "../permissions";
import { date } from "../format";
import { table } from "../ui";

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
  return <div className="flex flex-wrap items-center gap-1.5">
    <Button variant="mini" disabled={cloud.busy || pendingAction !== null} onClick={() => run("refresh", () => cloud.refreshInstance(instance.id))}>{pendingAction === "refresh" ? "Actualizando…" : "Actualizar estado"}</Button>
    {canRequest && <>
      <Select aria-label={`Acción sobre ${instance.name}`} className="min-h-[34px] text-[11px]" value={action} onChange={(event) => setAction(event.target.value as CloudAction)}>
        <option value="start">Encender</option>
        <option value="stop">{instance.provider === "azure" ? "Detener y desasignar" : "Apagar"}</option>
        <option value="restart">Reiniciar instancia</option>
      </Select>
      <Button variant="mini" disabled={cloud.busy || pendingAction !== null} onClick={() => run("request", () => cloud.request(instance, action))}>{pendingAction === "request" ? "Enviando…" : "Solicitar"}</Button>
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
    <PageHeading backTo="/" backLabel="Volver al resumen" eyebrow="Infraestructura cloud" title="AWS y Azure" subtitle="Instancias importadas y operaciones con aprobación."
      action={canConfigure ? <Button onClick={connectionForm.show}>Añadir conexión</Button> : undefined} />
    {can(user, "servers:read") && <p className="mb-5 max-w-3xl text-sm leading-6 text-muted">Para registrar una máquina por SSH o WinRM usa Servidores → Añadir servidor.{" "}<Link className="text-brand underline" to="/servidores">Añadir servidor por IP</Link></p>}
    {connectionForm.open && <CloudConnectionForm form={connectionForm.form} saving={connectionForm.saving} error={connectionForm.error}
      onFieldChange={connectionForm.setField} onProviderChange={connectionForm.providerChanged}
      onAuthModeChange={connectionForm.authModeChanged} onSubmit={connectionForm.save} onClose={connectionForm.close} />}
    {canDiscover && <CloudDiscovery cloud={cloud} canImport={can(user, "cloud:import")} />}
    <Panel className="mt-4">
      <h2 className="mb-1 font-display text-[22px] font-bold tracking-tight text-ink">Instancias importadas</h2>
      <p className="mb-4 text-[13px] text-muted">Las acciones afectan a toda la instancia. En Azure, apagar detiene y desasigna la VM. Los servicios del sistema se gestionan desde Servidores por SSH o WinRM.</p>
      <QueryPage result={cloud.result} retry={cloud.refresh}>
        {({ cloudInstances }) => <div className={table.wrap}><table className={table.root}>
          <thead><tr><th className={table.th}>Instancia</th><th className={table.th}>Proveedor y región</th><th className={table.th}>Último estado consultado</th><th className={table.th}>Acciones</th></tr></thead>
          <tbody>{cloudInstances.map((instance) => <tr key={instance.id}>
            <td className={table.td}><strong>{instance.name}</strong><div className="mt-1 break-all font-mono text-[11px] text-muted">{instance.resourceId}</div><small className="text-muted">{instance.scopeId}</small></td>
            <td className={table.td}>{instance.provider.toUpperCase()} · {instance.region}</td>
            <td className={table.td}>{instance.state}<div className="mt-1 text-muted">{date(instance.syncedAt)}</div></td>
            <td className={table.td}><InstanceActions instance={instance} cloud={cloud} canRequest={can(user, "cloud:request")} /></td>
          </tr>)}</tbody>
        </table>{!cloudInstances.length && <p className="px-4 py-6 text-[13px] text-muted">No hay instancias importadas en tu alcance.</p>}</div>}
      </QueryPage>
    </Panel>
  </>;
}
