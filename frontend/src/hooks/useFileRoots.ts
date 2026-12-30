import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, request } from "../api";
import type { SessionFeedback } from "./useRevision";
import { useRealtimeInvalidation } from "./useRealtime";

export type FileRootServer = {
  id: string;
  name: string;
  host: string;
  os: "linux" | "windows";
  connector: "ssh" | "winrm";
  fileRoots: string[];
  effectiveFileRoots: string[];
  defaultFileRoots: string[];
  usesDefaults: boolean;
};

type FileRootsResponse = { servers: FileRootServer[] };
type FileRootUpdateResponse = { server: FileRootServer };

const endpoint = "/api/settings/file-roots";

export function useFileRoots(enabled: boolean, feedback: SessionFeedback) {
  const { handleError, onExpired, showToast } = feedback;
  const [servers, setServers] = useState<FileRootServer[]>([]);
  const [loading, setLoading] = useState(false);
  const [savingIds, setSavingIds] = useState<Set<string>>(new Set());
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const inFlight = useRef(new Set<string>());

  const load = useCallback(async (signal?: AbortSignal) => {
    if (!enabled) return;
    setLoading(true);
    setError("");
    try {
      const data = await request<FileRootsResponse>(endpoint, { signal });
      setServers(data.servers);
      setMessage("");
    } catch (failure) {
      if (signal?.aborted) return;
      if (failure instanceof ApiError && failure.code === "UNAUTHENTICATED") {
        handleError(failure);
        return;
      }
      if (failure instanceof ApiError && failure.code === "FORBIDDEN") onExpired();
      setError(failure instanceof Error ? failure.message : "No se pudieron cargar las raíces permitidas.");
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, [enabled, handleError, onExpired]);

  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    load(controller.signal).catch(() => undefined);
    return () => controller.abort();
  }, [enabled, load]);

  useRealtimeInvalidation(["servers"], () => { load().catch(() => undefined); }, enabled);

  async function update(server: FileRootServer, roots: string[], successMessage: string): Promise<boolean> {
    if (inFlight.current.has(server.id)) return false;
    inFlight.current.add(server.id);
    setSavingIds(new Set(inFlight.current));
    setError("");
    setMessage("");
    try {
      const data = await request<FileRootUpdateResponse>(`${endpoint}/${server.id}`, {
        method: "PUT",
        body: JSON.stringify({ fileRoots: roots }),
      });
      setServers((current) => current.map((item) => item.id === server.id ? data.server : item));
      const success = successMessage.replace("{name}", data.server.name);
      setMessage(success);
      showToast(success);
      return true;
    } catch (failure) {
      if (failure instanceof ApiError && failure.code === "FORBIDDEN") onExpired();
      else handleError(failure);
      setError(failure instanceof Error ? failure.message : "No se pudieron guardar las raíces permitidas.");
      return false;
    } finally {
      inFlight.current.delete(server.id);
      setSavingIds(new Set(inFlight.current));
    }
  }

  async function saveRoots(server: FileRootServer, roots: string[]): Promise<boolean> {
    return update(server, roots, roots.length === 0
      ? "Se restauraron las rutas predeterminadas de {name}."
      : "Rutas permitidas actualizadas para {name}.");
  }

  async function resetRoots(server: FileRootServer): Promise<boolean> {
    return update(server, [], "Se restauraron las rutas predeterminadas de {name}.");
  }

  async function reload(): Promise<void> {
    await load();
  }

  return { servers, loading, savingIds, error, message, reload, saveRoots, resetRoots };
}
