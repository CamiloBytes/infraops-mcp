import { useCallback, useEffect, useState } from "react";
import { hasPermission, type PublicUser, type Role } from "@infraops/contracts";
import { request, ApiError } from "../api";
import { can } from "../permissions";
import { BackButton, ButtonLink, Badge } from "../atoms";
import { cx } from "../ui";
import { useRealtimeInvalidation, type SessionFeedback } from "../hooks";

type PermissionOverrideRow = {
  userId: string;
  email: string;
  displayName: string;
  role: Role;
  provider: string;
  allowedServerIds: string[] | null;
  overrides: Record<string, boolean>;
};

type RolesResponse = {
  permissions: string[];
  defaults: Record<Role, string[]>;
  roles: Record<Role, Record<string, boolean>>;
};

export function PermissionsPage({ user, feedback }: { user: PublicUser; feedback: SessionFeedback }) {
  const allowed = can(user, "permissions:manage");
  const [rows, setRows] = useState<PermissionOverrideRow[]>([]);
  const [permissions, setPermissions] = useState<string[]>([]);
  const [roleOverrides, setRoleOverrides] = useState<Record<Role, Record<string, boolean>> | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState<Set<string>>(new Set());
  const [message, setMessage] = useState<{ text: string; error?: boolean } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setMessage(null);
    try {
      const [users, rolesData] = await Promise.all([
        request<Array<{
          id: string; email: string; displayName: string; role: Role; provider: string;
          allowedServerIds: string[] | null; permissionOverrides: Record<string, boolean>;
        }>>("/api/settings/permissions"),
        request<RolesResponse>("/api/settings/roles"),
      ]);
      setRows(users.map((u) => ({
        userId: u.id, email: u.email, displayName: u.displayName, role: u.role, provider: u.provider,
        allowedServerIds: u.allowedServerIds, overrides: { ...u.permissionOverrides },
      })));
      setPermissions(rolesData.permissions);
      setRoleOverrides(rolesData.roles);
    } catch (error) {
      if (error instanceof ApiError && error.code === "FORBIDDEN") feedback.onExpired();
      else setMessage({ text: error instanceof Error ? error.message : "No se pudieron cargar los permisos.", error: true });
    } finally {
      setLoading(false);
    }
  }, [feedback]);

  useEffect(() => {
    if (!allowed) return;
    load().catch(() => undefined);
  }, [allowed, load]);
  useRealtimeInvalidation(["settings", "users"], () => { load().catch(() => undefined); }, allowed);

  if (!allowed) {
    return (
      <div className="flex flex-col items-center justify-center py-20 text-center">
        <h2 className="text-xl font-bold text-ink mb-2">Acceso denegado</h2>
        <p className="text-muted max-w-xs">
          Tu cuenta no tiene el permiso <code className="font-mono">permissions:manage</code> para gestionar permisos de usuarios.
        </p>
      </div>
    );
  }

  async function updatePermission(userId: string, permission: string, enabled: boolean | null) {
    const key = `${userId}:${permission}`;
    setSaving((prev) => new Set([...prev, key]));
    setMessage(null);
    try {
      const result = await request<{ ok: boolean; permissionOverrides: Record<string, boolean> }>("/api/settings/permissions", {
        method: "POST",
        body: JSON.stringify({ userId, permission, enabled }),
      });
      setRows((current) => current.map((row) => row.userId === userId ? { ...row, overrides: { ...result.permissionOverrides } } : row));
      setMessage({ text: enabled === null ? `Permiso "${permission}" restablecido al valor del rol.` : `Permiso "${permission}" actualizado.` });
    } catch (error) {
      if (error instanceof ApiError && error.code === "FORBIDDEN") feedback.onExpired();
      else setMessage({ text: error instanceof Error ? error.message : "No se pudo actualizar el permiso.", error: true });
    } finally {
      setSaving((prev) => { const next = new Set(prev); next.delete(key); return next; });
    }
  }

  const toneForRole = (role: Role) => {
    if (role === "root") return "warn";
    if (role === "admin") return "brand";
    return "neutral";
  };

  return (
    <div className="space-y-6">
      <BackButton to="/configuracion">Volver a Certificados</BackButton>
      <div className="bg-[#f8faf9] p-4 rounded-xl border border-line">
        <h3 className="text-sm font-semibold text-ink mb-2">Permisos por usuario</h3>
        <p className="text-[11px] text-muted mb-4">
          Cada casilla refleja el permiso efectivo: heredado del rol o impuesto como excepción del usuario. Al marcar/desmarcar se crea una
          excepción; si vuelve a coincidir con el permiso del rol, la excepción se elimina. Usa la <strong>×</strong> para restablecer al valor del rol.
        </p>
        <div className="flex flex-wrap gap-2">
          <ButtonLink to="/configuracion/roles" variant="outline">Roles y permisos</ButtonLink>
        </div>
      </div>

      {loading ? (
        <p role="status" className="p-4 text-sm text-muted">Cargando usuarios y permisos…</p>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-line bg-paper">
          <table className="w-full min-w-[900px] border-collapse text-[13px]">
            <thead>
              <tr>
                <th className="h-12 border-b border-line bg-[#f4f8f6] px-4 text-left text-[11px] font-semibold text-muted">Usuario</th>
                <th className="h-12 border-b border-line bg-[#f4f8f6] px-4 text-left text-[11px] font-semibold text-muted">Rol</th>
                <th className="h-12 border-b border-line bg-[#f4f8f6] px-4 text-left text-[11px] font-semibold text-muted">Alcance</th>
                <th className="h-12 border-b border-line bg-[#f4f8f6] px-4 text-left text-[11px] font-semibold text-muted">Permisos (rol + excepciones)</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.userId} className="hover:bg-[#fbfdfc]">
                  <td className="border-b border-[#eef2f0] px-4 py-4 align-middle text-[12px] text-ink">
                    <div className="font-semibold text-ink">{row.displayName}</div>
                    <div className="text-[10px] text-muted">{row.email} · {row.provider}</div>
                  </td>
                  <td className="border-b border-[#eef2f0] px-4 py-4 align-middle text-[12px] text-ink">
                    <Badge tone={toneForRole(row.role)}>{row.role}</Badge>
                  </td>
                  <td className="border-b border-[#eef2f0] px-4 py-4 align-middle text-[12px] text-ink">
                    <span className="font-mono text-[10px] text-muted">
                      {row.allowedServerIds === null ? "General" : `${row.allowedServerIds.length} servidor(es)`}
                    </span>
                  </td>
                  <td className="border-b border-[#eef2f0] px-4 py-4 align-middle text-[12px] text-ink">
                    <div className="flex flex-wrap gap-1.5">
                      {permissions.map((permission) => {
                        const rolePerms = roleOverrides?.[row.role] ?? {};
                        const roleEffective = hasPermission(row.role, {}, permission, rolePerms);
                        const hasOverride = Object.hasOwn(row.overrides, permission);
                        const effective = hasOverride ? Boolean(row.overrides[permission]) : roleEffective;
                        const key = `${row.userId}:${permission}`;
                        const busy = saving.has(key);
                        return (
                          <span
                            key={permission}
                            className={cx(
                              "inline-flex items-center gap-1 rounded border px-1.5 py-0.5",
                              hasOverride
                                ? (effective ? "border-brand bg-brand-soft" : "border-[#fca5a5] bg-[#fff1f1]")
                                : "border-line bg-paper",
                            )}
                            title={hasOverride
                              ? `Excepción de usuario: ${effective ? "permitido" : "denegado"} (rol: ${roleEffective ? "permitido" : "denegado"})`
                              : `Heredado del rol: ${roleEffective ? "permitido" : "denegado"}`}
                          >
                            <input
                              type="checkbox"
                              checked={effective}
                              disabled={busy}
                              onChange={async () => {
                                const next = !effective;
                                // Si el nuevo valor coincide con el permiso del rol, se elimina la excepción.
                                await updatePermission(row.userId, permission, next === roleEffective ? null : next);
                              }}
                              className="rounded border line-bg text-brand focus:ring-0"
                              aria-label={`${permission} de ${row.displayName}`}
                            />
                            <span className={cx(
                              "text-[10px] font-mono",
                              effective ? (hasOverride ? "font-semibold text-brand" : "text-ink") : "text-muted",
                            )}>
                              {permission}
                            </span>
                            {hasOverride && (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={async () => {
                                  await updatePermission(row.userId, permission, null);
                                }}
                                className="cursor-pointer border-0 bg-transparent px-0.5 text-[11px] leading-none text-muted hover:text-brand"
                                aria-label={`Restablecer ${permission} al valor del rol`}
                                title="Restablecer al valor del rol"
                              >
                                ×
                              </button>
                            )}
                          </span>
                        );
                      })}
                    </div>
                  </td>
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
        <p>• Bordes de colores indican excepción de usuario activa (azul permitido, rojo denegado). Las casillas sin borde son heredadas del rol.</p>
        <p>• Los permisos críticos (<code className="font-mono">settings:manage</code>, <code className="font-mono">permissions:manage</code>) no se pueden quitar a uno mismo ni al rol root.</p>
      </div>
    </div>
  );
}
