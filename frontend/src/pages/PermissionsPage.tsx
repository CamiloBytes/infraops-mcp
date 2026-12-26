import { useCallback, useEffect, useState } from "react";
import { request, ApiError } from "../api";
import { can } from "../permissions";
import { Button, ButtonLink, Badge } from "../atoms";
import { cx } from "../ui";
import type { PublicUser } from "@infraops/contracts";
import type { SessionFeedback } from "../hooks";
import { usePanelSession } from "../routes/session";

const ALL_PERMISSIONS = [
  "servers:read",
  "servers:write",
  "servers:health",
  "servers:exec",
  "servers:terminal",
  "servers:connect",
  "services:read",
  "users:read",
  "users:write",
  "actions:request",
  "actions:approve",
  "audit:read",
  "cloud:read",
  "cloud:discover",
  "cloud:import",
  "cloud:request",
  "cloud:approve",
  "cloud:configure",
  "settings:manage",
  "permissions:manage",
] as const;

type PermissionOverrideRow = {
  userId: string;
  email: string;
  displayName: string;
  role: string;
  provider: string;
  allowedServerIds: string[] | null;
  overrides: Record<string, boolean>;
};

export function PermissionsPage({ user, feedback }: { user: PublicUser; feedback: SessionFeedback }) {
  if (!can(user, "permissions:manage")) {
    return (
      <div className="flex flex-col items-center justify-center py-20 text-center">
        <h2 className="text-xl font-bold text-ink mb-2">Acceso denegado</h2>
        <p className="text-muted max-w-xs">
          Tu cuenta no tiene el permiso <code className="font-mono">permissions:manage</code> para gestionar permisos de roles.
        </p>
      </div>
    );
  }

  const [rows, setRows] = useState<PermissionOverrideRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState<Set<string>>(new Set());
  const [message, setMessage] = useState<{ text: string; error?: boolean } | null>(null);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setMessage(null);
    try {
      const data = await request<Array<{
        id: string;
        email: string;
        displayName: string;
        role: string;
        provider: string;
        allowedServerIds: string[] | null;
        permissionOverrides: Record<string, boolean>;
      }>>("/api/settings/permissions");
      setRows(
        data.map((u) => ({
          userId: u.id,
          email: u.email,
          displayName: u.displayName,
          role: u.role,
          provider: u.provider,
          allowedServerIds: u.allowedServerIds,
          overrides: { ...u.permissionOverrides },
        })),
      );
    } catch (error) {
      if (error instanceof ApiError && error.code === "FORBIDDEN") {
        feedback.onExpired();
      } else {
        setMessage({ text: error instanceof Error ? error.message : "No se pudo cargar la lista de usuarios.", error: true });
      }
    } finally {
      setLoading(false);
    }
  }, [feedback]);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  const togglePermission = async (userId: string, permission: string, enabled: boolean) => {
    setSaving((prev) => new Set([...prev, userId]));
    setMessage(null);
    try {
      await request<{ ok: boolean; permissionOverrides: Record<string, boolean> }>("/api/settings/permissions", {
        method: "POST",
        body: JSON.stringify({ userId, permission, enabled }),
      });
      setRows((current) =>
        current.map((row) =>
          row.userId === userId ? { ...row, overrides: { ...row.overrides, [permission]: enabled } } : row,
        ),
      );
      setMessage({ text: "Permiso actualizado." });
    } catch (error) {
      if (error instanceof ApiError && error.code === "FORBIDDEN") {
        feedback.onExpired();
      } else {
        setMessage({ text: error instanceof Error ? error.message : "No se pudo actualizar el permiso.", error: true });
      }
    } finally {
      setSaving((prev) => {
        const next = new Set(prev);
        next.delete(userId);
        return next;
      });
    }
  };

  const toneForRole = (role: string) => {
    if (role === "root") return "warn";
    if (role === "admin") return "brand";
    return "neutral";
  };

  return (
    <div className="space-y-6">
      <div className="bg-[#f8faf9] p-4 rounded-xl border border-line">
        <h3 className="text-sm font-semibold text-ink mb-2">Permisos por usuario</h3>
        <p className="text-[11px] text-muted">
          Asigna o quita permisos específicos a cada usuario. Los cambios se aplican inmediatamente y quedan registrados en auditoría.
        </p>
      </div>

      {loading ? (
        <p role="status" className="p-4 text-sm text-muted">Cargando usuarios…</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[700px] border-collapse text-[13px]">
            <thead>
              <tr>
                <th className="h-12 border-b border-line bg-[#f4f8f6] px-4 text-left text-[11px] font-semibold text-muted">Usuario</th>
                <th className="h-12 border-b border-line bg-[#f4f8f6] px-4 text-left text-[11px] font-semibold text-muted">Rol</th>
                <th className="h-12 border-b border-line bg-[#f4f8f6] px-4 text-left text-[11px] font-semibold text-muted">Proveedor</th>
                <th className="h-12 border-b border-line bg-[#f4f8f6] px-4 text-left text-[11px] font-semibold text-muted">Alcance</th>
                <th className="h-12 border-b border-line bg-[#f4f8f6] px-4 text-left text-[11px] font-semibold text-muted">Permisos</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.userId} className="hover:bg-[#fbfdfc]">
                  <td className="border-b border-[#eef2f0] px-4 py-4 align-middle text-[12px] text-ink">
                    <div className="font-semibold text-ink">{row.displayName}</div>
                    <div className="text-[10px] text-muted">{row.email}</div>
                  </td>
                  <td className="border-b border-[#eef2f0] px-4 py-4 align-middle text-[12px] text-ink">
                    <Badge tone={toneForRole(row.role)}>{row.role}</Badge>
                  </td>
                  <td className="border-b border-[#eef2f0] px-4 py-4 align-middle text-[12px] text-ink">
                    <span className="font-mono text-[10px] text-muted">{row.provider}</span>
                  </td>
                  <td className="border-b border-[#eef2f0] px-4 py-4 align-middle text-[12px] text-ink">
                    <span className="font-mono text-[10px] text-muted">
                      {row.allowedServerIds === null ? "General" : `${row.allowedServerIds.length} servidor(es)`}
                    </span>
                  </td>
                  <td className="border-b border-[#eef2f0] px-4 py-4 align-middle text-[12px] text-ink">
                    <div className="flex flex-wrap gap-1">
                      {ALL_PERMISSIONS.map((permission) => {
                        const enabled = row.overrides[permission] ?? false;
                        const isCritical = permission === "settings:manage" || permission === "permissions:manage";
                        return (
                          <label
                            key={permission}
                            className="inline-flex items-center gap-1.5 cursor-pointer"
                            onClick={() => togglePermission(row.userId, permission, !enabled)}
                          >
                            <input
                              type="checkbox"
                              checked={enabled}
                              readOnly
                              disabled={saving.has(row.userId)}
                              className="rounded border line-bg text-brand focus:ring-0"
                            />
                            <span
                              className={cx(
                                "text-[10px] font-mono",
                                enabled ? "text-brand" : "text-muted",
                                isCritical && "opacity-70",
                              )}
                              title={isCritical ? "Crítico: solo Root puede cambiarlo a otros" : undefined}
                            >
                              {permission}
                            </span>
                          </label>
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
          className={`mt-4 rounded-md border px-3 py-2 text-[11px] ${
            message.error
              ? "border-[#fca5a5] bg-[#fff1f1] text-[#8f4637]"
              : "border-[#2dd4bf] bg-[#f0fdfa] text-[#173b41]"
          }`}
        >
          {message.text}
        </div>
      )}

      <ButtonLink to="/" variant="text" className="mt-4 inline-block">
        Volver al resumen
      </ButtonLink>

      <div className="mt-6 text-[10px] text-muted">
        <p>
          • Los permisos críticos (
          <code className="font-mono">settings:manage</code>,
          <code className="font-mono">permissions:manage</code>
          ) solo pueden ser modificados por Root.
        </p>
        <p>• Cada cambio queda registrado en la auditoría con el usuario que lo hizo.</p>
      </div>
    </div>
  );
}
