import { useState } from "react";
import type { CloudConnection, CloudConnectionInput } from "@infraops/contracts";
import { gql } from "../api";
import type { SessionFeedback } from "./useRevision";

export function useCloudConnectionForm(feedback: SessionFeedback, onCreated: (connection: CloudConnection) => void) {
  const [open, setOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  async function save(input: CloudConnectionInput) {
    if (saving) return;
    setSaving(true);
    setError("");
    try {
      const data = await gql<{ createCloudConnection: CloudConnection }>(`mutation($input: CloudConnectionInput!) {
        createCloudConnection(input: $input) { id name provider scopeId regions }
      }`, { input });
      setOpen(false);
      feedback.showToast("Conexión guardada. Pulsa Descubrir para consultar las instancias.");
      onCreated(data.createCloudConnection);
    } catch (failure) {
      setError("No se pudo guardar la conexión. Revisa los datos y tus permisos.");
      feedback.handleError(failure);
    } finally { setSaving(false); }
  }

  return { open, saving, error, save, show() { setError(""); setOpen(true); }, close() { if (!saving) setOpen(false); } };
}
