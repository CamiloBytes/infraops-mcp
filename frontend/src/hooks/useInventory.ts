import { useRef, useState, type FormEvent } from "react";
import type { PublicServer } from "@infraops/contracts";
import { ApiError, gql } from "../api";
import { useQuery } from "./useQuery";
import { useRevision, type SessionFeedback } from "./useRevision";
import { useFeedback } from "../providers/FeedbackProvider";
import { emptyForm, serverSchema, type ServerForm } from "../validation";

const query = "query { servers { id name host os connector location port tags credentialConfigured createdAt } }";

function registrationInput({ id: _id, tags, username, password, privateKey, passphrase, hostFingerprint, ...server }: ServerForm) {
  return {
    ...server,
    tags: tags.split(",").map((tag) => tag.trim()).filter(Boolean),
    credentials: {
      username,
      ...(password ? { password } : {}),
      ...(privateKey ? { privateKey } : {}),
      ...(passphrase ? { passphrase } : {}),
      ...(hostFingerprint ? { hostFingerprint } : {}),
    },
  };
}

export function useInventory(enabled: boolean, feedback: SessionFeedback) {
  const { onExpired, handleError, showToast } = feedback;
  const { confirm } = useFeedback();
  const [revision, refresh] = useRevision(["servers"]);
  const result = useQuery<{ servers: PublicServer[] }>(query, enabled, revision, onExpired);
  const [form, setForm] = useState<ServerForm | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const inFlight = useRef(false);

  function openCreate() { setError(""); setForm({ ...emptyForm }); }

  function openEdit(server: PublicServer) {
    setError("");
    setForm({
      ...emptyForm, id: server.id, name: server.name, host: server.host, os: server.os,
      connector: server.connector, port: server.port, tags: server.tags.join(", "),
      location: server.location ?? "on_premise",
    });
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!form || inFlight.current) return;
    const parsed = serverSchema.safeParse(form);
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message ?? "Revisa los datos del servidor.");
      return;
    }
    inFlight.current = true;
    setSaving(true);
    setError("");
    const input = registrationInput(parsed.data);
    try {
      if (form.id) {
        await gql(`mutation($id: ID!, $input: ServerInput!) { updateServer(id: $id, input: $input) { id } }`, { id: form.id, input });
      } else {
        await gql(`mutation($input: ServerInput!) { createServer(input: $input) { id } }`, { input });
      }
      setForm(null);
      showToast(form.id ? "Servidor actualizado" : "Servidor agregado");
      refresh();
    } catch (failure) {
      setError(failure instanceof ApiError ? failure.message : "No se pudo guardar el servidor. Revisa los datos e inténtalo de nuevo.");
      handleError(failure);
    } finally { inFlight.current = false; setSaving(false); }
  }

  async function remove(server: PublicServer): Promise<boolean> {
    const confirmed = await confirm({
      title: `¿Eliminar ${server.name}?`,
      description: "Se retirará del inventario y dejará de estar disponible para operaciones por MCP y panel.",
      confirmLabel: "Eliminar servidor",
      cancelLabel: "Conservar",
      tone: "danger",
    });
    if (!confirmed) return false;
    try {
      const result = await gql<{ deleteServer: boolean }>(`mutation($id: ID!) { deleteServer(id: $id) }`, { id: server.id });
      if (!result.deleteServer) throw new ApiError("El servidor ya no está disponible.", "NOT_FOUND");
      showToast("Servidor eliminado");
      refresh();
      return true;
    } catch (error) {
      handleError(error);
      return false;
    }
  }

  return { result, revision, refresh, form, setForm, saving, error, openCreate, openEdit, save, remove };
}
