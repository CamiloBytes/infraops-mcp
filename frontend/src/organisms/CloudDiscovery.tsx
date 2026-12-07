import { useState } from "react";
import type { useCloudInventory } from "../hooks/useCloudInventory";
import { QueryPage } from "../molecules/QueryPage";

export function CloudDiscovery({ cloud, canImport }: { cloud: ReturnType<typeof useCloudInventory>; canImport: boolean }) {
  const [pending, setPending] = useState<string | null>(null);
  async function run(key: string, action: () => Promise<void>) {
    setPending(key);
    try { await action(); }
    finally { setPending(null); }
  }
  return <section className="cloud-section cloud-panel">
    <h2>Descubrir instancias</h2>
    <QueryPage result={cloud.connections} retry={cloud.refresh}>
      {({ cloudConnections }) => cloudConnections.length ? <>
        <label className="cloud-selector">Conexión configurada
          <select value={cloud.connectionId} disabled={cloud.busy} onChange={(event) => cloud.selectConnection(event.target.value)}>
            <option value="">Selecciona una cuenta o suscripción</option>
            {cloudConnections.map((connection) => <option key={connection.id} value={connection.id}>{connection.name} · {connection.provider.toUpperCase()}</option>)}
          </select>
        </label>
        <button className="button outline" disabled={!cloud.connectionId || cloud.busy || pending !== null} onClick={() => run("discover", cloud.discover)}>
          {pending === "discover" ? "Descubriendo…" : "Descubrir"}
        </button>
      </> : <p>Añade una conexión AWS o Azure con el botón Añadir conexión. Si no aparece, solicita permiso de configuración y alcance general al administrador.</p>}
    </QueryPage>
    {cloud.discovered.length > 0 && <div className="table-wrap"><table>
      <thead><tr><th>Instancia</th><th>Región</th><th>Estado</th><th /></tr></thead>
      <tbody>{cloud.discovered.map((instance) => <tr key={instance.resourceId}>
        <td>{instance.name}<div className="server-host">{instance.resourceId}</div></td>
        <td>{instance.region}</td><td>{instance.state}</td>
        <td>{canImport && <button className="mini-button" disabled={cloud.busy || pending !== null} onClick={() => run(instance.resourceId, () => cloud.importInstance(instance))}>{pending === instance.resourceId ? "Importando…" : "Importar"}</button>}</td>
      </tr>)}</tbody>
    </table></div>}
  </section>;
}
