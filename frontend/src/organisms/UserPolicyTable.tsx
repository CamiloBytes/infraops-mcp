import type { FormEvent } from "react";
import type { PublicUser as User, PublicServer as Server } from "@infraops/contracts";
import { labels } from "../format";

export function RoleGuide() {
  return <div className="role-guide"><div><b className="role-dot root" /><strong>Root</strong><span>Superadministración</span></div><div><b className="role-dot admin" /><strong>Admin</strong><span>Servidores, roles y aprobaciones</span></div><div><b className="role-dot operator" /><strong>Operator</strong><span>Consultas y solicitudes</span></div><div><b className="role-dot reader" /><strong>Reader</strong><span>Solo consultas</span></div></div>;
}

export function UserPolicyRow({ user, servers, editor, editable, onSave }: { user: User; servers: Pick<Server, "id" | "name">[]; editor: User; editable: boolean; onSave: (event: FormEvent<HTMLFormElement>, user: User) => void }) {
  const formId = `policy-${user.id}`;
  const root = editor.role === "root";
  servers = [...servers, ...(user.allowedServerIds ?? []).filter((id) => !servers.some((server) => server.id === id)).map((id) => ({ id, name: `Recurso asignado ${id}` }))];
  const canEdit = editable && (root || (user.role !== "root" && user.permissionOverridesJson === "{}" && (editor.allowedServerIds === null || (user.allowedServerIds !== null && user.allowedServerIds.every((id) => editor.allowedServerIds?.includes(id))))));
  return <tr><td><div className="server-name">{user.displayName}</div><div className="server-host">{user.email}</div></td><td>{user.provider === "local" ? "Local · pruebas" : "SSO corporativo"}</td><td><select className="role-select" disabled={!canEdit} name="role" form={formId} defaultValue={user.role}>{Object.entries(labels).filter(([role]) => root || role !== "root" || user.role === "root").map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></td><td><label className="all-servers"><input type="checkbox" disabled={!canEdit || editor.allowedServerIds !== null} name="allServers" form={formId} defaultChecked={user.allowedServerIds === null} /> Todos los servidores</label><select className="scope-select" disabled={!canEdit} name="servers" form={formId} multiple size={1} defaultValue={user.allowedServerIds ?? []} aria-label="Servidores permitidos">{servers.map((server) => <option key={server.id} value={server.id}>{server.name}</option>)}</select>{root && <details className="permission-details"><summary>Excepciones de permisos</summary><input disabled={!canEdit} name="overrides" form={formId} defaultValue={user.permissionOverridesJson || "{}"} aria-label="Excepciones de permisos JSON" /></details>}</td><td><form id={formId} onSubmit={(event) => onSave(event, user)}>{canEdit && <button className="mini-button">Guardar</button>}</form></td></tr>;
}
