import { useCallback, useEffect, useState } from "react";
import { hasPermission, criticalPermissions, roles as roleList, type PublicUser, type Role } from "@infraops/contracts";
import { request, ApiError } from "../api";
import { can } from "../permissions";
import { BackButton, ButtonLink } from "../atoms";
import { cx } from "../ui";
import { useRealtimeInvalidation, type SessionFeedback } from "../hooks";

const roleLabels: Record<Role, string> = {
  root: "Root",
  admin: "Administrador",
  operator: "Operador",
  reader: "Lector",
};

type RoleOverrides = Record<Role, Record<string, boolean>>;

type RolesResponse = {
  permissions: string[];
  defaults: Record<Role, string[]>;
  roles: RoleOverrides;
};

export function RolePermissionsPage({ user, feedback }: { user: PublicUser; feedback: SessionFeedback }) {
  const allowed = can(user, "permissions:manage");
  const [data, setData] = useState<RolesResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState<Set<string>>(new Set());
  const [message, setMessage] = useState<{ text: string; error?: boolean } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setMessage(null);
    try {
      const result = await request<RolesResponse>("/api/settings/roles");
      setData(result);
    } catch (error) {
      if (error instanceof ApiError && error.code === "FORBIDDEN") feedback.onExpired();
      else setMessage({ text: error instanceof Error ? error.message : "No se pudieron cargar los permisos de roles.", error: true });
    } finally {
      setLoading(false);
    }
  }, [feedback]);

  useEffect(() => {
    if (!allowed) return;
    load().catch(() => undefined);
  }, [allowed, load]);
  useRealtimeInvalidation(["settings"], () => { load().catch(() => undefined); }, allowed);

  if (!allowed) {
    return (
      <div className="flex flex-col items-center justify-center py-20 text-center">
        <h2 className="text-xl font-bold text-ink mb-2">Acceso denegado</h2>
        <p className="text-muted max-w-xs">
          Tu cuenta no tiene el permiso <code className="font-mono">permissions:manage</code> para gestionar permisos de roles.
        </p>
      </div>
    );
  }

  const toggle = async (role: Role, permission: string, current: boolean) => {
    const key = `${role}:${permission}`;
    setSaving((prev) => new Set([...prev, key]));
    setMessage(null);
    try {
      const result = await request<{ ok: boolean; role: Role; overrides: Record<string, boolean> }>("/api/settings/roles", {
        method: "POST",
        body: JSON.stringify({ role, permission, enabled: !current }),
      });
      setData((prev) => prev ? { ...prev, roles: { ...prev.roles, [result.role]: result.overrides } } : prev);
      setMessage({ text: `Permiso "${permission}" actualizado para el rol ${roleLabels[result.role]}.` });
    } catch (error) {
      if (error instanceof ApiError && error.code === "FORBIDDEN") feedback.onExpired();
      else setMessage({ text: error instanceof Error ? error.message : "No se pudo actualizar el permiso del rol.", error: true });
    } finally {
      setSaving((prev) => { const next = new Set(prev); next.delete(key); return next; });
    }
  };

  const isCritical = (permission: string) => (criticalPermissions as readonly string[]).includes(permission);

  return (
    <div className="space-y-6">
      <BackButton to="/configuracion">Volver a Certificados</BackButton>
      <div className="bg-[#f8faf9] p-4 rounded-xl border border-line">
        <h3 className="text-sm font-semibold text-ink mb-2">Roles y permisos</h3>
        <p className="text-[11px] text-muted mb-4">
          Permisos base por rol. Los cambios se aplican a todos los usuarios con ese rol salvo que tengan una excepción propia en
          <ButtonLink to="/configuracion/permisos" variant="text" className="mx-1">Permisos por usuario</ButtonLink>.
          Precedencia: excepción de usuario → permiso del rol → permiso por defecto.
        </p>
      </div>

      {loading && <p role="status" className="text-sm text-muted">Cargando permisos de roles…</p>}

      {data && (
        <div className="overflow-x-auto rounded-xl border border-line bg-paper">
          <table className="w-full min-w-[760px] border-collapse text-[13px]">
            <thead>
              <tr>
                <th className="h-12 border-b border-line bg-[#f4f8f6] px-4 text-left text-[11px] font-semibold text-muted">Permiso</th>
                {roleList.map((role) => (
                  <th key={role} className="h-12 border-b border-line bg-[#f4f8f6] px-4 text-center text-[11px] font-semibold text-muted">
                    {roleLabels[role]}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data.permissions.map((permission) => (
                <tr key={permission} className="hover:bg-[#fbfdfc]">
                  <td className="border-b border-[#eef2f0] px-4 py-2.5 align-middle">
                    <span className={cx("font-mono text-[11px]", isCritical(permission) ? "font-semibold text-[#a95836]" : "text-ink")}>
                      {permission}
                    </span>
                    {isCritical(permission) && <span className="ml-2 text-[9px] uppercase tracking-wide text-[#a95836]">crítico</span>}
                  </td>
                  {roleList.map((role) => {
                    const overrides = data.roles[role] ?? {};
                    const checked = hasPermission(role, {}, permission, overrides);
                    const overridden = Object.hasOwn(overrides, permission);
                    const key = `${role}:${permission}`;
                    return (
                      <td key={role} className="border-b border-[#eef2f0] px-4 py-2.5 text-center align-middle">
                        <label className="inline-flex items-center gap-2 cursor-pointer" title={overridden ? "Personalizado (distinto del valor por defecto del rol)" : "Valor por defecto del rol"}>
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={saving.has(key)}
                            onChange={() => toggle(role, permission, checked)}
                            className="rounded border line-bg text-brand focus:ring-0"
                            aria-label={`${permission} para ${roleLabels[role]}`}
                          />
                          {overridden && <span className="text-[9px] font-semibold uppercase text-brand">rol</span>}
                        </label>
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {message && (
        <div
          role="alert"
          className={`rounded-md border px-3 py-2 text-[11px] ${
            message.error ? "border-[#fca5a5] bg-[#fff1f1] text-[#8f4637]" : "border-[#2dd4bf] bg-[#f0fdfa] text-[#173b41]"
          }`}
        >
          {message.text}
        </div>
      )}

      <div className="text-[10px] text-muted space-y-1">
        <p>• Los permisos críticos (<code className="font-mono">settings:manage</code>, <code className="font-mono">permissions:manage</code>) no se pueden quitar al rol root ni a tu propio rol.</p>
        <p>• Cada cambio queda registrado en la auditoría indicando rol, permiso y si se concedió o retiró.</p>
      </div>
    </div>
  );
}
