import { useEffect, useRef, useState, type FormEvent } from "react";
import type { CloudConnectionInput, CloudProvider } from "@infraops/contracts";
import { TextField } from "../molecules/TextField";
import { cloudConnectionSchema } from "../validation";

type FormValues = CloudConnectionInput & { regionsText: string };
const initial: FormValues = { name: "", provider: "aws", scopeId: "", regions: [], regionsText: "", authMode: "keys" };

export function CloudConnectionForm({ saving, error, onSave, onClose }: {
  saving: boolean; error: string; onSave: (input: CloudConnectionInput) => Promise<void>; onClose: () => void;
}) {
  const [form, setForm] = useState<FormValues>(initial);
  const [validationError, setValidationError] = useState("");
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => { dialog.current?.showModal(); }, []);
  const field = (name: keyof FormValues, value: string) => setForm((current) => ({ ...current, [name]: value }));

  function providerChanged(provider: CloudProvider) {
    // Provider switches clear all authentication fields, including secrets.
    setForm({ ...initial, name: form.name, provider, authMode: provider === "aws" ? "keys" : "secret" });
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const parsed = cloudConnectionSchema.safeParse(form);
    if (!parsed.success) {
      setValidationError(parsed.error.issues[0]?.message ?? "Revisa los datos de la conexión.");
      return;
    }
    setValidationError("");
    const { regionsText, ...values } = parsed.data;
    await onSave({ ...values, regions: regionsText.split(",").map((region) => region.trim()).filter(Boolean) });
  }

  return <dialog ref={dialog} className="modal" aria-labelledby="cloud-connection-title" onCancel={(event) => {
    event.preventDefault();
    if (!saving) onClose();
  }}>
    <form onSubmit={submit} autoComplete="off">
      <div className="modal-header"><h2 id="cloud-connection-title">Añadir conexión AWS o Azure</h2>
        <button type="button" className="icon-button" disabled={saving} aria-label="Cerrar formulario" onClick={onClose}>×</button>
      </div>
      <fieldset disabled={saving} className="cloud-form-fields">
        <div className="form-grid">
          <TextField label="Nombre de la conexión" value={form.name} required maxLength={100} autoFocus onChange={(event) => field("name", event.target.value)} placeholder="Producción" />
          <label>Proveedor<select value={form.provider} onChange={(event) => providerChanged(event.target.value as CloudProvider)}>
            <option value="aws">AWS EC2</option><option value="azure">Azure Virtual Machines</option>
          </select></label>
          <TextField label={form.provider === "aws" ? "ID de cuenta AWS" : "ID de suscripción Azure"} required value={form.scopeId}
            pattern={form.provider === "aws" ? "[0-9]{12}" : "[a-fA-F0-9-]{36}"}
            placeholder={form.provider === "aws" ? "123456789012" : "UUID de la suscripción"} onChange={(event) => field("scopeId", event.target.value)} />
          <TextField label="Regiones separadas por comas" required value={form.regionsText} onChange={(event) => field("regionsText", event.target.value)} placeholder={form.provider === "aws" ? "us-east-1, eu-west-1" : "eastus, westeurope"} />
          <label className="full-field">Autenticación<select value={form.authMode} onChange={(event) => setForm((current) => ({
            ...initial, name: current.name, provider: current.provider, scopeId: current.scopeId,
            regionsText: current.regionsText, authMode: event.target.value as CloudConnectionInput["authMode"],
          }))}>
            {form.provider === "aws" ? <>
              <option value="keys">Access key y secret key</option><option value="runtime">Identidad del backend / rol IAM</option><option value="profile">Perfil AWS del backend</option>
            </> : <>
              <option value="secret">Aplicación de Azure / service principal</option><option value="managed">Identidad administrada</option>
              <option value="workload">Identidad federada del backend</option><option value="cli">Sesión Azure CLI del backend (desarrollo)</option>
            </>}
          </select></label>
          {form.authMode === "keys" && <>
            <TextField label="Access key ID" value={form.accessKeyId ?? ""} required maxLength={256} onChange={(event) => field("accessKeyId", event.target.value)} />
            <TextField label="Secret access key" type="password" value={form.secretAccessKey ?? ""} required maxLength={4096} onChange={(event) => field("secretAccessKey", event.target.value)} autoComplete="new-password" />
            <TextField label="Session token (si las credenciales son temporales)" type="password" value={form.sessionToken ?? ""} maxLength={16384} onChange={(event) => field("sessionToken", event.target.value)} autoComplete="new-password" />
          </>}
          {form.authMode === "profile" && <TextField label="Nombre del perfil AWS" required value={form.profile ?? ""} onChange={(event) => field("profile", event.target.value)} hint="Debe existir para el usuario o contenedor que ejecuta InfraOps." />}
          {form.provider === "azure" && ["secret", "managed", "workload"].includes(form.authMode) && <>
            {form.authMode !== "managed" && <TextField label="Tenant ID" required={form.authMode === "secret"} value={form.tenantId ?? ""} onChange={(event) => field("tenantId", event.target.value)} />}
            <TextField label={`Client ID${form.authMode === "managed" ? " (opcional, identidad asignada por el usuario)" : ""}`} required={form.authMode === "secret"} value={form.clientId ?? ""} onChange={(event) => field("clientId", event.target.value)} />
            {form.authMode === "secret" && <TextField label="Valor del secreto de aplicación" type="password" required value={form.clientSecret ?? ""} maxLength={4096} autoComplete="new-password" onChange={(event) => field("clientSecret", event.target.value)} hint="Introduce el valor del secreto, no su identificador." />}
          </>}
        </div>
      </fieldset>
      <p className="form-note">Las credenciales se guardan cifradas. Al guardar se valida el formato; Descubrir comprobará el acceso real al proveedor. Las identidades de backend deben estar disponibles donde corre InfraOps.</p>
      {(validationError || error) && <p className="error-text" role="alert">{validationError || error}</p>}
      <div className="modal-actions"><button type="button" className="button outline" disabled={saving} onClick={onClose}>Cancelar</button>
        <button type="submit" className="button primary" disabled={saving}>{saving ? "Guardando…" : "Guardar conexión"}</button></div>
    </form>
  </dialog>;
}
