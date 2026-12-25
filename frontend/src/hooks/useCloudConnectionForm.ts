import { useCallback, useState, type FormEvent } from "react";
import type { CloudConnection, CloudConnectionInput, CloudProvider } from "@infraops/contracts";
import { gql } from "../api";
import { cloudConnectionSchema, emptyCloudConnectionForm, type CloudConnectionFormField, type CloudConnectionFormValues } from "../validation";
import type { SessionFeedback } from "./useRevision";

export function useCloudConnectionForm(feedback: SessionFeedback, onCreated: (connection: CloudConnection) => void) {
  const [open, setOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [validationError, setValidationError] = useState("");
  const [form, setForm] = useState<CloudConnectionFormValues>(emptyCloudConnectionForm);

  const setField = useCallback((field: CloudConnectionFormField, value: string) => {
    setValidationError("");
    setForm((current) => ({ ...current, [field]: value }));
  }, []);

  const providerChanged = useCallback((provider: CloudProvider) => {
    setValidationError("");
    // Provider switches clear all authentication fields, including secrets.
    setForm((current) => ({
      ...emptyCloudConnectionForm, name: current.name, provider, authMode: provider === "aws" ? "keys" : "secret",
    }));
  }, []);

  const authModeChanged = useCallback((authMode: CloudConnectionInput["authMode"]) => {
    setValidationError("");
    setForm((current) => ({
      ...emptyCloudConnectionForm, name: current.name, provider: current.provider, scopeId: current.scopeId,
      regionsText: current.regionsText, authMode,
    }));
  }, []);

  const show = useCallback(() => {
    setForm(emptyCloudConnectionForm);
    setValidationError("");
    setError("");
    setOpen(true);
  }, []);

  const close = useCallback(() => {
    if (saving) return;
    setForm(emptyCloudConnectionForm);
    setValidationError("");
    setOpen(false);
  }, [saving]);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving) return;
    const parsed = cloudConnectionSchema.safeParse(form);
    if (!parsed.success) {
      setValidationError(parsed.error.issues[0]?.message ?? "Revisa los datos de la conexión.");
      return;
    }
    setValidationError("");
    const { regionsText, ...values } = parsed.data;
    const input: CloudConnectionInput = {
      ...values,
      regions: regionsText.split(",").map((region) => region.trim()).filter(Boolean),
    };
    setSaving(true);
    setError("");
    try {
      const data = await gql<{ createCloudConnection: CloudConnection }>(`mutation($input: CloudConnectionInput!) {
        createCloudConnection(input: $input) { id name provider scopeId regions }
      }`, { input });
      setForm(emptyCloudConnectionForm);
      setOpen(false);
      feedback.showToast("Conexión guardada. Pulsa Descubrir para consultar las instancias.");
      onCreated(data.createCloudConnection);
    } catch (failure) {
      setError("No se pudo guardar la conexión. Revisa los datos y tus permisos.");
      feedback.handleError(failure);
    } finally { setSaving(false); }
  }

  return {
    open, saving, error: validationError || error, form,
    setField, providerChanged, authModeChanged, save, show, close,
  };
}
