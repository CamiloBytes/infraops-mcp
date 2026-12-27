import { useEffect, useRef, type FormEvent } from "react";
import { motion } from "motion/react";
import type { CloudProvider } from "@infraops/contracts";
import type { CloudConnectionFormField, CloudConnectionFormValues } from "../validation";
import { TextField } from "../molecules";
import { Button, Field, Select } from "../atoms";
import { modalMotion } from "../motion";

export function CloudConnectionForm({ form, saving, error, onFieldChange, onProviderChange, onAuthModeChange, onSubmit, onClose }: {
  form: CloudConnectionFormValues;
  saving: boolean;
  error: string;
  onFieldChange: (name: CloudConnectionFormField, value: string) => void;
  onProviderChange: (provider: CloudProvider) => void;
  onAuthModeChange: (authMode: CloudConnectionFormValues["authMode"]) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  onClose: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => { dialog.current?.showModal(); }, []);

  return <dialog ref={dialog} className="m-auto w-[min(860px,calc(100vw-32px))] max-h-[90dvh] overflow-hidden rounded-2xl border border-line bg-paper p-0 text-ink shadow-[0_30px_100px_rgba(9,29,34,0.34)] [&::backdrop]:bg-[rgba(9,29,34,0.65)] [&::backdrop]:backdrop-blur-md" aria-labelledby="cloud-connection-title" onCancel={(event) => {
    event.preventDefault();
    if (!saving) onClose();
  }}>
    <motion.form {...modalMotion} onSubmit={onSubmit} autoComplete="off" className="flex max-h-[90dvh] flex-col">
      <div className="flex shrink-0 items-center justify-between border-b border-line bg-paper px-7 py-5">
        <h2 id="cloud-connection-title" className="m-0 font-display text-2xl font-bold">Añadir conexión AWS o Azure</h2>
        <button type="button" className="grid size-9 place-items-center rounded-full bg-bg text-xl text-muted transition hover:bg-brand-soft hover:text-brand" disabled={saving} aria-label="Cerrar formulario" onClick={onClose}>×</button>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-7 py-4 [scrollbar-gutter:stable]">
        <fieldset disabled={saving} className="m-0 min-w-0 border-0 p-0">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <TextField label="Nombre de la conexión" value={form.name} required maxLength={100} autoFocus onChange={(event) => onFieldChange("name", event.target.value)} placeholder="Producción" />
          <Field label="Proveedor">
            <Select className="min-h-[44px] w-full" value={form.provider} onChange={(event) => onProviderChange(event.target.value as CloudProvider)}>
              <option value="aws">AWS EC2</option><option value="azure">Azure Virtual Machines</option>
            </Select>
          </Field>
          <TextField label={form.provider === "aws" ? "ID de cuenta AWS" : "ID de suscripción Azure"} required value={form.scopeId}
            pattern={form.provider === "aws" ? "[0-9]{12}" : "[a-fA-F0-9-]{36}"}
            placeholder={form.provider === "aws" ? "123456789012" : "UUID de la suscripción"} onChange={(event) => onFieldChange("scopeId", event.target.value)} />
          <TextField label="Regiones separadas por comas" required value={form.regionsText} onChange={(event) => onFieldChange("regionsText", event.target.value)} placeholder={form.provider === "aws" ? "us-east-1, eu-west-1" : "eastus, westeurope"} />
          <Field label="Autenticación" className="md:col-span-2">
            <Select className="min-h-[44px] w-full" value={form.authMode} onChange={(event) => onAuthModeChange(event.target.value as CloudConnectionFormValues["authMode"])}>
              {form.provider === "aws" ? <>
                <option value="keys">Access key y secret key</option><option value="runtime">Identidad del backend / rol IAM</option><option value="profile">Perfil AWS del backend</option>
              </> : <>
                <option value="secret">Aplicación de Azure / service principal</option><option value="managed">Identidad administrada</option>
                <option value="workload">Identidad federada del backend</option><option value="cli">Sesión Azure CLI del backend (desarrollo)</option>
              </>}
            </Select>
          </Field>
          {form.authMode === "keys" && <>
            <TextField label="Access key ID" value={form.accessKeyId ?? ""} required maxLength={256} onChange={(event) => onFieldChange("accessKeyId", event.target.value)} />
            <TextField label="Secret access key" type="password" value={form.secretAccessKey ?? ""} required maxLength={4096} onChange={(event) => onFieldChange("secretAccessKey", event.target.value)} autoComplete="new-password" />
            <TextField label="Session token (si las credenciales son temporales)" type="password" value={form.sessionToken ?? ""} maxLength={16384} onChange={(event) => onFieldChange("sessionToken", event.target.value)} autoComplete="new-password" />
          </>}
          {form.authMode === "profile" && <TextField label="Nombre del perfil AWS" required value={form.profile ?? ""} onChange={(event) => onFieldChange("profile", event.target.value)} hint="Debe existir para el usuario o contenedor que ejecuta InfraOps." />}
          {form.provider === "azure" && ["secret", "managed", "workload"].includes(form.authMode) && <>
            {form.authMode !== "managed" && <TextField label="Tenant ID" required={form.authMode === "secret"} value={form.tenantId ?? ""} onChange={(event) => onFieldChange("tenantId", event.target.value)} />}
            <TextField label={`Client ID${form.authMode === "managed" ? " (opcional, identidad asignada por el usuario)" : ""}`} required={form.authMode === "secret"} value={form.clientId ?? ""} onChange={(event) => onFieldChange("clientId", event.target.value)} />
            {form.authMode === "secret" && <TextField label="Valor del secreto de aplicación" type="password" required value={form.clientSecret ?? ""} maxLength={4096} autoComplete="new-password" onChange={(event) => onFieldChange("clientSecret", event.target.value)} hint="Introduce el valor del secreto, no su identificador." />}
          </>}
        </div>
        </fieldset>
      </div>

      <p className="mx-7 mt-4 rounded-lg border-l-2 border-brand bg-brand-soft px-3 py-2.5 text-[12px] leading-relaxed text-muted">Las credenciales se guardan cifradas. Al guardar se valida el formato; Descubrir comprobará el acceso real al proveedor. Las identidades de backend deben estar disponibles donde corre InfraOps.</p>
      {error && <p className="mx-7 mt-3 text-[12px] text-[#a34435]" role="alert">{error}</p>}
      <div className="flex shrink-0 justify-end gap-2 border-t border-line bg-paper px-7 py-4 shadow-[0_-10px_24px_rgba(17,52,53,0.04)]">
        <Button variant="outline" disabled={saving} onClick={onClose}>Cancelar</Button>
        <Button variant="primary" type="submit" disabled={saving}>{saving ? "Guardando…" : "Guardar conexión"}</Button>
      </div>
    </motion.form>
  </dialog>;
}
