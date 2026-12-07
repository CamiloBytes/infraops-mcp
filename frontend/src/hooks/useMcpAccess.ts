import { useEffect, useRef, useState } from "react";
import type { ApiToken } from "@infraops/contracts";
import { ApiError, gql } from "../api";
import { useQuery } from "./useQuery";
import { useRevision, type SessionFeedback } from "./useRevision";

const query = "query { apiTokens { id label createdAt lastUsedAt } }";

export function useMcpAccess(enabled: boolean, feedback: SessionFeedback) {
  const { onExpired, handleError, showToast } = feedback;
  const [revision, refresh] = useRevision();
  const result = useQuery<{ apiTokens: ApiToken[] }>(query, enabled, revision, onExpired);
  const [token, setToken] = useState("");
  const creation = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!enabled) setToken("");
    return () => creation.current?.abort();
  }, [enabled]);

  async function create() {
    const label = window.prompt("Nombre para el token, por ejemplo: cliente de IA")?.trim();
    if (!label || (creation.current && !creation.current.signal.aborted)) return;
    const operation = new AbortController();
    creation.current = operation;
    try {
      const { createApiToken } = await gql<{ createApiToken: { token: string } }>(
        `mutation($label: String!) { createApiToken(label: $label) { token } }`, { label }, operation.signal,
      );
      if (!operation.signal.aborted) {
        setToken(createApiToken.token);
        refresh();
      }
    } catch (error) {
      if (!operation.signal.aborted) handleError(error);
    } finally {
      if (creation.current === operation) creation.current = null;
    }
  }

  async function revoke(id: string) {
    if (!window.confirm("Este token dejará de funcionar inmediatamente. ¿Revocarlo?")) return;
    try {
      const result = await gql<{ revokeApiToken: boolean }>(`mutation($id: ID!) { revokeApiToken(id: $id) }`, { id });
      if (!result.revokeApiToken) throw new ApiError("El token ya no está disponible.", "NOT_FOUND");
      showToast("Token revocado");
      refresh();
    } catch (error) { handleError(error); }
  }

  async function copy(value: string) {
    try { await navigator.clipboard.writeText(value); showToast("Copiado al portapapeles"); }
    catch { showToast("No se pudo acceder al portapapeles", true); }
  }

  return { result, refresh, token, closeToken: () => setToken(""), create, revoke, copy };
}
