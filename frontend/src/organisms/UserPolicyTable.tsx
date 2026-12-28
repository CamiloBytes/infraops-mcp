import { useState, type FormEvent } from "react";
import type { PublicUser as User, PublicServer as Server, Role } from "@infraops/contracts";
import { labels } from "../format";
import { Button, Field, Input, Panel, Select } from "../atoms";
import { table } from "../ui";

const roleColors: Record<string, string> = {
  root: "bg-[#348374]",
  admin: "bg-[#d99163]",
  operator: "bg-[#6f86ae]",
  reader: "bg-[#9aab9f]",
};

export function RoleGuide() {
  const roles = [
    ["root", "Root", "Superadministración"],
    ["admin", "Admin", "Servidores, roles y aprobaciones"],
    ["operator", "Operator", "Consultas y solicitudes"],
    ["reader", "Reader", "Solo consultas"],
  ] as const;
  return (
    <div className="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {roles.map(([key, name, description]) => (
        <div key={key} className="flex min-h-[84px] items-center gap-3 rounded-xl border border-line bg-paper px-4 py-3">
          <b className={`size-2 shrink-0 rounded-full ${roleColors[key]}`} aria-hidden="true" />
          <div><strong className="block text-sm font-bold text-ink">{name}</strong><span className="text-[12px] text-muted">{description}</span></div>
        </div>
      ))}
    </div>
  );
}

export function UserPolicyRow({ user, servers, editor, editable, onSave }: { user: User; servers: Pick<Server, "id" | "name">[]; editor: User; editable: boolean; onSave: (event: FormEvent<HTMLFormElement>, user: User) => void }) {
  const formId = `policy-${user.id}`;
  const root = editor.role === "root";
  const scopeOptions = [
    ...servers,
    ...(user.allowedServerIds ?? []).filter((id) => !servers.some((server) => server.id === id)).map((id) => ({ id, name: `Recurso asignado ${id}` })),
  ];
  const canEdit = editable && (root || (user.role !== "root" && user.permissionOverridesJson === "{}" && (editor.allowedServerIds === null || (user.allowedServerIds !== null && user.allowedServerIds.every((id) => editor.allowedServerIds?.includes(id))))));
  return (
    <tr>
      <td className={table.td}><div className="font-semibold text-ink">{user.displayName}</div><div className="mt-1 font-mono text-[11px] text-muted">{user.email}</div></td>
      <td className={table.td}>{user.provider === "local" ? "Local · pruebas" : "SSO corporativo"}</td>
      <td className={table.td}>
        <Select className="min-h-[36px] disabled:opacity-50" disabled={!canEdit} name="role" form={formId} defaultValue={user.role}>
          {Object.entries(labels).filter(([role]) => root || role !== "root" || user.role === "root").map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </Select>
      </td>
      <td className={table.td}>
        <label className="mb-1.5 flex items-center gap-1.5 text-[11px] text-muted"><input type="checkbox" disabled={!canEdit || editor.allowedServerIds !== null} name="allServers" form={formId} defaultChecked={user.allowedServerIds === null} /> Todos los servidores</label>
        <Select className="min-h-[36px] w-full min-w-[150px] disabled:opacity-50" disabled={!canEdit} name="servers" form={formId} multiple size={1} defaultValue={user.allowedServerIds ?? []} aria-label="Servidores permitidos">
          {scopeOptions.map((server) => <option key={server.id} value={server.id}>{server.name}</option>)}
        </Select>
        {root && <details className="mt-2"><summary className="cursor-pointer text-[11px] text-muted">Excepciones de permisos</summary><input className="mt-1.5 w-full rounded-md border border-line px-2 py-1 font-mono text-[11px]" disabled={!canEdit} name="overrides" form={formId} defaultValue={user.permissionOverridesJson || "{}"} aria-label="Excepciones de permisos JSON" /></details>}
      </td>
      <td className={table.td}>
        <form id={formId} onSubmit={(event) => onSave(event, user)}>{canEdit && <Button variant="mini" type="submit">Guardar</Button>}</form>
      </td>
    </tr>
  );
}

export function CreateLocalUserForm({ servers, editor, onCreate, onCancel }: {
  servers: Pick<Server, "id" | "name">[];
  editor: User;
  onCreate: (input: { email: string; displayName: string; role: Role; password: string; allowedServerIds: string[] | null }) => Promise<void>;
  onCancel: () => void;
}) {
  const root = editor.role === "root";
  const canAllServers = editor.allowedServerIds === null;
  const scopedServers = canAllServers
    ? servers
    : servers.filter((server) => editor.allowedServerIds?.includes(server.id));
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("operator");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [allServers, setAllServers] = useState(canAllServers);
  const [selectedServers, setSelectedServers] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const trimmedName = displayName.trim();
    const normalizedEmail = email.trim().toLowerCase();
    if (trimmedName.length < 2) { setError("El nombre debe tener al menos 2 caracteres."); return; }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) { setError("El correo electrónico no es válido."); return; }
    if (password.length < 12) { setError("La contraseña debe tener al menos 12 caracteres."); return; }
    if (!/^[\x20-\x7E]+$/.test(password)) { setError("La contraseña solo puede usar caracteres ASCII imprimibles."); return; }
    if (password !== confirmPassword) { setError("Las contraseñas no coinciden."); return; }
    if (!allServers && !canAllServers && scopedServers.length === 0) {
      setError("No tienes servidores disponibles para asignar al usuario.");
      return;
    }
    setSubmitting(true);
    try {
      await onCreate({
        email: normalizedEmail,
        displayName: trimmedName,
        role,
        password,
        allowedServerIds: allServers ? null : selectedServers,
      });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "No se pudo crear el usuario local.");
    } finally {
      setSubmitting(false);
    }
  }

  return <Panel className="mb-4">
    <div className="mb-4">
      <h2 className="m-0 font-display text-xl font-bold tracking-tight text-ink">Agregar usuario local</h2>
      <p className="m-0 mt-1 text-[12px] leading-relaxed text-muted">Crea una cuenta con correo y contraseña para iniciar sesión en el panel. Para probar aprobaciones necesitas al menos dos cuentas con permiso <code>actions:approve</code> (rol Admin o Root).</p>
    </div>
    <form className="grid gap-4" onSubmit={submit} aria-label="Crear usuario local">
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Nombre visible" hint="Se muestra en solicitudes, aprobaciones y auditoría.">
          <Input required minLength={2} maxLength={80} value={displayName} onChange={(event) => setDisplayName(event.target.value)} placeholder="Ana Pérez" />
        </Field>
        <Field label="Correo electrónico" hint="Se usa para iniciar sesión en el panel.">
          <Input required type="email" autoComplete="off" maxLength={254} value={email} onChange={(event) => setEmail(event.target.value)} placeholder="ana@empresa.local" />
        </Field>
        <Field label="Rol" hint="Admin y Root pueden aprobar; Operator puede solicitar cambios; Reader solo consulta.">
          <Select value={role} onChange={(event) => setRole(event.target.value as Role)}>
            {Object.entries(labels).filter(([value]) => root || value !== "root").map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </Select>
        </Field>
        <Field label="Contraseña" hint="Mínimo 12 caracteres ASCII imprimibles.">
          <Input required type="password" autoComplete="new-password" minLength={12} maxLength={128} value={password} onChange={(event) => setPassword(event.target.value)} />
        </Field>
        <Field label="Confirmar contraseña">
          <Input required type="password" autoComplete="new-password" minLength={12} maxLength={128} value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} />
        </Field>
      </div>
      <div className="rounded-xl border border-line bg-brand-soft/40 px-3.5 py-3 text-[12px] text-muted">
        <label className="flex items-center gap-2 font-semibold text-ink">
          <input type="checkbox" checked={allServers} disabled={!canAllServers} onChange={(event) => setAllServers(event.target.checked)} />
          Todos los servidores
        </label>
        {!canAllServers && <p className="m-0 mt-1 text-[11px]">Tu cuenta tiene alcance acotado; el nuevo usuario solo puede recibir servidores dentro de ese alcance.</p>}
        {!allServers && <Field label="Servidores permitidos" className="mt-3" hint="Mantén Ctrl o Cmd para seleccionar varios.">
          <Select multiple size={Math.min(6, Math.max(2, scopedServers.length))} value={selectedServers} onChange={(event) => setSelectedServers(Array.from(event.target.selectedOptions, (option) => option.value))}>
            {scopedServers.map((server) => <option key={server.id} value={server.id}>{server.name}</option>)}
          </Select>
        </Field>}
      </div>
      {error && <p role="alert" className="m-0 rounded-lg border border-[#f0d0c1] bg-[#fff7f3] px-3 py-2 text-[12px] text-[#b55032]">{error}</p>}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={submitting}>{submitting ? "Creando…" : "Crear usuario"}</Button>
        <Button type="button" variant="outline" onClick={onCancel} disabled={submitting}>Cancelar</Button>
      </div>
    </form>
  </Panel>;
}
