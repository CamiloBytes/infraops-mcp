import { useEffect, useRef, type FormEvent } from "react";
import type { ServerLocation } from "@infraops/contracts";
import { TextField } from "../molecules/TextField";
import { serverLocationLabels } from "../format";

export type ServerForm = {
  id?: string;
  name: string;
  host: string;
  location: ServerLocation;
  os: "linux" | "windows";
  connector: "ssh" | "winrm";
  port: number;
  username: string;
  password: string;
  privateKey: string;
  passphrase: string;
  hostFingerprint: string;
  tags: string;
};
export const emptyForm: ServerForm = {
  name: "", host: "", location: "on_premise", os: "linux", connector: "ssh", port: 22,
  username: "", password: "", privateKey: "", passphrase: "", hostFingerprint: "", tags: "",
};

export function ServerFormModal({ form, setForm, onSubmit, onClose, saving = false, error = "" }: {
  form: ServerForm; setForm: (form: ServerForm | null) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void; onClose: () => void; saving?: boolean; error?: string;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => { dialog.current?.showModal(); }, []);
  const text = (key: keyof ServerForm, value: string) => setForm({ ...form, [key]: value });
  function setOs(os: "linux" | "windows") {
    setForm({ ...form, os, connector: os === "windows" ? "winrm" : "ssh", port: os === "windows" ? 5986 : 22 });
  }

  return <dialog ref={dialog} className="modal" aria-labelledby="server-form-title" onCancel={(event) => {
    event.preventDefault();
    if (!saving) onClose();
  }}>
    <form onSubmit={onSubmit}>
      <div className="modal-header">
        <h2 id="server-form-title">{form.id ? "Editar servidor" : "Añadir servidor"}</h2>
        <button type="button" className="icon-button" aria-label="Cerrar formulario" disabled={saving} onClick={onClose}>×</button>
      </div>
      <fieldset disabled={saving} className="cloud-form-fields"><div className="form-grid">
        <label className="full-field">¿Dónde está el servidor?
          <select value={form.location} onChange={(event) => setForm({ ...form, location: event.target.value as ServerLocation })}>
            <option value="on_premise">{serverLocationLabels.on_premise}</option>
            <option value="aws">{serverLocationLabels.aws}</option>
            <option value="azure">{serverLocationLabels.azure}</option>
          </select>
        </label>
        <TextField label="Nombre visible" required maxLength={100} value={form.name} autoFocus placeholder="Producción web 01" onChange={(event) => text("name", event.target.value)} />
        <TextField label="IP o nombre DNS" required maxLength={253} value={form.host} placeholder="10.20.4.12 o servidor.example.com" onChange={(event) => text("host", event.target.value)} />
        <label>Sistema operativo<select value={form.os} onChange={(event) => setOs(event.target.value as "linux" | "windows")}>
          <option value="linux">Linux</option><option value="windows">Windows</option>
        </select></label>
        <TextField label="Protocolo" readOnly value={form.connector === "ssh" ? "SSH" : "WinRM sobre TLS"} />
        <TextField label="Puerto" type="number" required min={1} max={65535} value={form.port} onChange={(event) => setForm({ ...form, port: Number(event.target.value) })} />
        <TextField label="Usuario remoto" required autoComplete="off" value={form.username} placeholder={form.location === "aws" ? "ubuntu o ec2-user" : "Usuario del servidor"} onChange={(event) => text("username", event.target.value)} />
        <TextField label="Contraseña" type="password" autoComplete="new-password" required={form.connector === "winrm"} value={form.password} onChange={(event) => text("password", event.target.value)} hint={form.connector === "ssh" ? "Introduce una contraseña o una llave privada SSH." : undefined} />
        {form.connector === "ssh" && <>
          <label className="full-field">Llave privada SSH<textarea rows={3} value={form.privateKey} placeholder="Pega el contenido de la llave privada, por ejemplo tu archivo .pem" onChange={(event) => text("privateKey", event.target.value)} /></label>
          <TextField label="Passphrase de la llave (si tiene)" type="password" autoComplete="new-password" value={form.passphrase} onChange={(event) => text("passphrase", event.target.value)} />
          <TextField label="Huella SHA-256 del host SSH" required value={form.hostFingerprint} placeholder="SHA256:…" onChange={(event) => text("hostFingerprint", event.target.value)} hint="Solicita la huella al administrador del host y verifícala por un canal de confianza." />
        </>}
        <TextField label="Etiquetas separadas por comas" value={form.tags} placeholder="producción, web" onChange={(event) => text("tags", event.target.value)} />
      </div></fieldset>
      <p className="form-note">Usa una IP o DNS accesible desde InfraOps y las credenciales del sistema operativo. Para administrar el encendido o apagado de la instancia, impórtala desde AWS y Azure.</p>
      {error && <p className="error-text" role="alert">{error}</p>}
      <div className="modal-actions">
        <button type="button" className="button outline" disabled={saving} onClick={onClose}>Cancelar</button>
        <button className="button primary" disabled={saving}>{saving ? "Guardando…" : "Guardar servidor"}</button>
      </div>
    </form>
  </dialog>;
}
