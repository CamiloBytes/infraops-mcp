import { useState } from "react";
import type { useCloudInventory } from "../hooks";
import { QueryPage } from "../molecules";
import { Button, Field, Panel, Select } from "../atoms";
import { table } from "../ui";

export function CloudDiscovery({ cloud, canImport }: { cloud: ReturnType<typeof useCloudInventory>; canImport: boolean }) {
  const [pending, setPending] = useState<string | null>(null);
  async function run(key: string, action: () => Promise<void>) {
    setPending(key);
    try { await action(); }
    finally { setPending(null); }
  }
  return <Panel className="mt-4">
    <h2 className="mb-4 font-display text-[22px] font-bold tracking-tight text-ink">Descubrir instancias</h2>
    <QueryPage result={cloud.connections} retry={cloud.refresh}>
      {({ cloudConnections }) => cloudConnections.length ? <div className="flex flex-wrap items-end gap-3">
        <Field label="Conexión configurada">
          <Select className="min-h-[44px] min-w-[260px]" value={cloud.connectionId} disabled={cloud.busy} onChange={(event) => cloud.selectConnection(event.target.value)}>
            <option value="">Selecciona una cuenta o suscripción</option>
            {cloudConnections.map((connection) => <option key={connection.id} value={connection.id}>{connection.name} · {connection.provider.toUpperCase()}</option>)}
          </Select>
        </Field>
        <Button variant="outline" disabled={!cloud.connectionId || cloud.busy || pending !== null} onClick={() => run("discover", cloud.discover)}>
          {pending === "discover" ? "Descubriendo…" : "Descubrir"}
        </Button>
      </div> : <p className="text-[13px] text-muted">Añade una conexión AWS o Azure con el botón Añadir conexión. Si no aparece, solicita permiso de configuración y alcance general al administrador.</p>}
    </QueryPage>
    {cloud.discovered.length > 0 && <div className={`${table.wrap} mt-4`}><table className={table.root}>
      <thead><tr><th className={table.th}>Instancia</th><th className={table.th}>Región</th><th className={table.th}>Estado</th><th className={table.th} /></tr></thead>
      <tbody>{cloud.discovered.map((instance) => <tr key={instance.resourceId}>
        <td className={table.td}>{instance.name}<div className="mt-1 break-all font-mono text-[11px] text-muted">{instance.resourceId}</div></td>
        <td className={table.td}>{instance.region}</td><td className={table.td}>{instance.state}</td>
        <td className={table.td}>{canImport && <Button variant="mini" disabled={cloud.busy || pending !== null} onClick={() => run(instance.resourceId, () => cloud.importInstance(instance))}>{pending === instance.resourceId ? "Importando…" : "Importar"}</Button>}</td>
      </tr>)}</tbody>
    </table></div>}
  </Panel>;
}
