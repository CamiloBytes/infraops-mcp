import { useEffect, useRef, useState } from "react";
import type { CloudAction, CloudConnection, CloudInstance, DiscoveredInstance } from "@infraops/contracts";
import { gql } from "../api";
import { useQuery } from "./useQuery";
import { useRevision, type SessionFeedback } from "./useRevision";
import { useFeedback } from "../providers/FeedbackProvider";

export const cloudInstanceFields = "id connectionId provider scopeId resourceId name region state os syncedAt";
export const cloudInventoryQuery = `query { cloudInstances { ${cloudInstanceFields} } }`;

export function useCloudInventory(canDiscover: boolean, feedback: SessionFeedback) {
  const { confirm } = useFeedback();
  const [revision, refresh] = useRevision(["cloud"]);
  const result = useQuery<{ cloudInstances: CloudInstance[] }>(cloudInventoryQuery, true, revision, feedback.onExpired);
  const connections = useQuery<{ cloudConnections: CloudConnection[] }>(
    "query { cloudConnections { id name provider scopeId regions } }", canDiscover, revision, feedback.onExpired,
  );
  const [connectionId, setConnection] = useState("");
  const [discovered, setDiscovered] = useState<DiscoveredInstance[]>([]);
  const [busy, setBusy] = useState(false);
  const discovery = useRef<AbortController | null>(null);
  useEffect(() => () => discovery.current?.abort(), []);

  function selectConnection(id: string) {
    discovery.current?.abort();
    setConnection(id);
    setDiscovered([]);
    setBusy(false);
  }

  async function discover() {
    if (!connectionId) return;
    discovery.current?.abort();
    const operation = new AbortController();
    discovery.current = operation;
    setBusy(true);
    setDiscovered([]);
    try {
      const data = await gql<{ discoverCloudInstances: DiscoveredInstance[] }>(
        "query($connectionId: ID!) { discoverCloudInstances(connectionId: $connectionId) { resourceId name region state os } }",
        { connectionId }, operation.signal,
      );
      if (!operation.signal.aborted) {
        setDiscovered(data.discoverCloudInstances);
        if (!data.discoverCloudInstances.length) feedback.showToast("No se encontraron instancias en las regiones configuradas");
      }
    } catch (error) { if (!operation.signal.aborted) feedback.handleError(error); }
    finally { if (!operation.signal.aborted) setBusy(false); }
  }

  async function importInstance(instance: DiscoveredInstance) {
    setBusy(true);
    try {
      await gql(`mutation($connectionId: ID!, $resourceId: String!, $region: String!) {
        importCloudInstance(connectionId: $connectionId, resourceId: $resourceId, region: $region) { id }
      }`, { connectionId, resourceId: instance.resourceId, region: instance.region });
      feedback.showToast("Instancia importada");
      refresh();
    } catch (error) { feedback.handleError(error); }
    finally { setBusy(false); }
  }

  async function refreshInstance(id: string) {
    setBusy(true);
    try {
      await gql("mutation($id: ID!) { refreshCloudInstance(id: $id) { id } }", { id });
      refresh();
    } catch (error) { feedback.handleError(error); }
    finally { setBusy(false); }
  }

  async function request(instance: CloudInstance, action: CloudAction) {
    const description = action === "stop" && instance.provider === "azure" ? "detener y desasignar" : cloudActionLabel(action);
    const confirmed = await confirm({
      title: `¿Solicitar ${description} la instancia?`,
      description: `Instancia: ${instance.name} (${instance.provider.toUpperCase()} · ${instance.region}). Otra persona deberá aprobar la solicitud antes de ejecutarla.`,
      confirmLabel: "Enviar solicitud",
    });
    if (!confirmed) return;
    setBusy(true);
    try {
      await gql(`mutation($instanceId: ID!, $action: ServiceAction!) {
        requestCloudAction(instanceId: $instanceId, action: $action) { id }
      }`, { instanceId: instance.id, action });
      feedback.showToast("Solicitud de instancia enviada a Aprobaciones");
    } catch (error) { feedback.handleError(error); }
    finally { setBusy(false); }
  }

  return { result, refresh, connections, connectionId, selectConnection, discovered, busy, discover, importInstance, refreshInstance, request };
}

export function cloudActionLabel(action: CloudAction) {
  return { start: "encender", stop: "apagar", restart: "reiniciar" }[action];
}
