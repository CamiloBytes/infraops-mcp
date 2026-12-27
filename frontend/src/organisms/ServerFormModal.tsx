import { useEffect, useRef, type FormEvent } from "react";
import { motion } from "motion/react";
import type { ServerLocation } from "@infraops/contracts";
import type { ServerForm } from "../validation";
import { TextField } from "../molecules";
import { Button, Field, Select, TextArea } from "../atoms";
import { serverLocationLabels } from "../format";
import { modalMotion } from "../motion";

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

  return <dialog ref={dialog} className="m-auto w-[min(900px,calc(100vw-32px))] max-h-[92dvh] overflow-hidden rounded-2xl border border-line bg-paper p-0 text-ink shadow-[0_30px_100px_rgba(9,29,34,0.34)] [&::backdrop]:bg-[rgba(9,29,34,0.65)] [&::backdrop]:backdrop-blur-md" aria-labelledby="server-form-title" onCancel={(event) => {
    event.preventDefault();
    if (!saving) onClose();
  }}>
    <motion.form {...modalMotion} onSubmit={onSubmit} autoComplete="off" className="flex max-h-[92dvh] flex-col">
      <div className="flex shrink-0 items-center justify-between border-b border-line bg-paper px-7 py-4">
        <h2 id="server-form-title" className="m-0 font-display text-2xl font-bold">{form.id ? "Editar servidor" : "Añadir servidor"}</h2>
        <button type="button" className="grid size-9 place-items-center rounded-full bg-bg text-xl text-muted transition hover:bg-brand-soft hover:text-brand focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand" aria-label="Cerrar formulario" disabled={saving} onClick={onClose}>×</button>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-7 py-4 [scrollbar-gutter:stable]">
        <fieldset disabled={saving} className="m-0 min-w-0 border-0 p-0">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <Field label="¿Dónde está el servidor?" className="md:col-span-2">
            <Select className="min-h-[44px] w-full" value={form.location} onChange={(event) => setForm({ ...form, location: event.target.value as ServerLocation })}>
              <option value="on_premise">{serverLocationLabels.on_premise}</option>
              <option value="aws">{serverLocationLabels.aws}</option>
              <option value="azure">{serverLocationLabels.azure}</option>
            </Select>
          </Field>
          <TextField label="Nombre visible" required maxLength={100} value={form.name} autoFocus placeholder="Producción web 01" onChange={(event) => text("name", event.target.value)} />
          <TextField label="IP o nombre DNS" required maxLength={253} value={form.host} placeholder="10.20.4.12 o servidor.example.com" onChange={(event) => text("host", event.target.value)} />
          <Field label="Sistema operativo">
            <Select className="min-h-[44px] w-full" value={form.os} onChange={(event) => setOs(event.target.value as "linux" | "windows")}>
              <option value="linux">Linux</option><option value="windows">Windows</option>
            </Select>
          </Field>
          <TextField label="Protocolo" readOnly value={form.connector === "ssh" ? "SSH" : "WinRM sobre TLS"} />
          <TextField label="Puerto" type="number" required min={1} max={65535} value={form.port} onChange={(event) => setForm({ ...form, port: Number(event.target.value) })} />
          <TextField label="Usuario remoto" required autoComplete="off" value={form.username} placeholder={form.location === "aws" ? "ubuntu o ec2-user" : "Usuario del servidor"} onChange={(event) => text("username", event.target.value)} />
          <TextField label="Contraseña" type="password" autoComplete="new-password" required={form.connector === "winrm"} value={form.password} onChange={(event) => text("password", event.target.value)} hint={form.connector === "ssh" ? "Contraseña o llave privada SSH." : undefined} />
          {form.connector === "ssh" ? (
            <TextField label="Passphrase de la llave (si tiene)" type="password" autoComplete="new-password" value={form.passphrase} onChange={(event) => text("passphrase", event.target.value)} />
          ) : (
            <TextField label="Etiquetas separadas por comas" value={form.tags} placeholder="producción, web" onChange={(event) => text("tags", event.target.value)} />
          )}
          {form.connector === "ssh" && (
            <motion.div
              initial={{ opacity: 0, y: -4 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.18, ease: "easeOut" }}
              className="grid grid-cols-1 gap-3 md:col-span-2 md:grid-cols-2"
            >
              <Field label="Llave privada SSH" className="md:col-span-2" hint="Pega el contenido completo de la llave privada. Puedes dejarla vacía si usarás contraseña.">
                <TextArea rows={2} value={form.privateKey} placeholder="Pega el contenido de la llave privada, por ejemplo tu archivo .pem" onChange={(event) => text("privateKey", event.target.value)} className="min-h-[82px] max-h-[170px] resize-y font-mono text-[12px]" />
              </Field>
              <TextField label="Huella SHA-256 del host SSH" required value={form.hostFingerprint} placeholder="SHA256:…" onChange={(event) => text("hostFingerprint", event.target.value)} hint="Verifícala por un canal de confianza." />
              <TextField label="Etiquetas separadas por comas" value={form.tags} placeholder="producción, web" onChange={(event) => text("tags", event.target.value)} />
            </motion.div>
          )}
        </div>
        <p className="mt-3 rounded-lg border-l-2 border-brand bg-brand-soft px-3 py-2 text-[11px] leading-relaxed text-muted">Usa una IP o DNS accesible desde InfraOps y las credenciales del sistema operativo. Para administrar el encendido o apagado de la instancia, impórtala desde AWS y Azure.</p>
        </fieldset>
      </div>

      {error && <p className="mx-7 mt-2 text-[12px] text-[#a34435]" role="alert">{error}</p>}
      <div className="flex shrink-0 justify-end gap-2 border-t border-line bg-paper px-7 py-3 shadow-[0_-10px_24px_rgba(17,52,53,0.04)]">
        <Button variant="outline" disabled={saving} onClick={onClose}>Cancelar</Button>
        <Button variant="primary" type="submit" disabled={saving}>{saving ? "Guardando…" : "Guardar servidor"}</Button>
      </div>
    </motion.form>
  </dialog>;
}
