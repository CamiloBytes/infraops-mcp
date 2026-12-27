import type { FormEvent } from "react";
import type { PublicUser as User, PublicServer as Server } from "@infraops/contracts";
import { labels } from "../format";
import { Button, Select } from "../atoms";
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
