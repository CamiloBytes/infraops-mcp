import { useCallback, useEffect, useState, type FormEvent } from "react";
import type { OperationWindow, OperationWindowKind, PublicUser } from "@infraops/contracts";
import { ApiError, request } from "../api";
import { Badge, Button, Field, Input, Panel, Select } from "../atoms";
import { EmptyState } from "../molecules";
import { useFeedback } from "../providers/FeedbackProvider";
import { useInventory, type SessionFeedback } from "../hooks";
import { can } from "../permissions";
import { cx, table } from "../ui";

function toLocalInput(date: Date): string {
  const adjusted = new Date(date.getTime() - date.getTimezoneOffset() * 60_000);
  return adjusted.toISOString().slice(0, 16);
}

function formatDate(value: string): string {
  try {
    return new Intl.DateTimeFormat("es-CO", { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));
  } catch {
    return value;
  }
}

function isActive(window: OperationWindow): boolean {
  const now = Date.now();
  return new Date(window.startsAt).getTime() <= now && now < new Date(window.endsAt).getTime();
}

export function OperationWindowsPage({ user, feedback }: { user: PublicUser; feedback: SessionFeedback }) {
  const allowed = can(user, "settings:manage");
  const { confirm } = useFeedback();
  const inventory = useInventory(allowed && can(user, "servers:read"), feedback);
  const servers = inventory.result.status === "ready" ? inventory.result.data.servers : [];
  const [windows, setWindows] = useState<OperationWindow[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [kind, setKind] = useState<OperationWindowKind>("maintenance");
  const [serverId, setServerId] = useState("");
  const [startsAt, setStartsAt] = useState(() => toLocalInput(new Date()));
  const [endsAt, setEndsAt] = useState(() => toLocalInput(new Date(Date.now() + 60 * 60 * 1000)));

  const load = useCallback(async (signal?: AbortSignal) => {
    if (!allowed) return;
    setLoading(true);
    setError("");
    try {
      const data = await request<{ windows: OperationWindow[] }>("/api/operations/windows", { signal });
      setWindows(data.windows);
    } catch (failure) {
      if (signal?.aborted) return;
      if (failure instanceof ApiError && failure.code === "UNAUTHENTICATED") feedback.onExpired();
      else setError(failure instanceof Error ? failure.message : "No se pudieron cargar las ventanas de operación.");
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, [allowed, feedback]);

  useEffect(() => {
    if (!allowed) return;
    const controller = new AbortController();
    load(controller.signal).catch(() => undefined);
    return () => controller.abort();
  }, [allowed, load]);

  if (!allowed) {
    return <EmptyState title="Acceso denegado" text="Tu cuenta necesita settings:manage para administrar ventanas de operación." />;
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) {
      setError("El nombre de la ventana es obligatorio.");
      return;
    }
    const startDate = new Date(startsAt);
    const endDate = new Date(endsAt);
    if (Number.isNaN(startDate.getTime()) || Number.isNaN(endDate.getTime())) {
      setError("Indica fechas de inicio y fin válidas.");
      return;
    }
    if (endDate.getTime() <= startDate.getTime()) {
      setError("La ventana debe terminar después de iniciar.");
      return;
    }
    setSaving(true);
    setError("");
    try {
      await request<{ window: OperationWindow }>("/api/operations/windows", {
        method: "POST",
        body: JSON.stringify({
          name: trimmed,
          kind,
          serverId: serverId || null,
          startsAt: startDate.toISOString(),
          endsAt: endDate.toISOString(),
        }),
      });
      feedback.showToast(kind === "freeze" ? "Congelamiento programado" : "Ventana de mantenimiento programada");
      setName("");
      setStartsAt(toLocalInput(new Date()));
      setEndsAt(toLocalInput(new Date(Date.now() + 60 * 60 * 1000)));
      await load();
    } catch (failure) {
      if (failure instanceof ApiError && failure.code === "UNAUTHENTICATED") feedback.onExpired();
      else {
        const message = failure instanceof Error ? failure.message : "No se pudo crear la ventana de operación.";
        setError(message);
        feedback.showToast(message, true);
      }
    } finally {
      setSaving(false);
    }
  }

  async function remove(window: OperationWindow) {
    const confirmed = await confirm({
      title: `¿Eliminar "${window.name}"?`,
      description: window.kind === "freeze"
        ? "El congelamiento dejará de bloquear solicitudes y aprobaciones de operaciones."
        : "La ventana de mantenimiento dejará de permitir operaciones programadas.",
      confirmLabel: "Eliminar ventana",
      cancelLabel: "Conservar",
      tone: "danger",
    });
    if (!confirmed) return;
    setDeletingId(window.id);
    setError("");
    try {
      await request<{ deleted: boolean }>(`/api/operations/windows/${window.id}`, { method: "DELETE" });
      feedback.showToast("Ventana de operación eliminada");
      await load();
    } catch (failure) {
      if (failure instanceof ApiError && failure.code === "UNAUTHENTICATED") feedback.onExpired();
      else {
        const message = failure instanceof Error ? failure.message : "No se pudo eliminar la ventana.";
        setError(message);
        feedback.showToast(message, true);
      }
    } finally {
      setDeletingId(null);
    }
  }

  return <div className="space-y-6">
    <div className="rounded-xl border border-line bg-[#f8faf9] p-4">
      <h3 className="mb-1 text-sm font-semibold text-ink">Ventanas de operación</h3>
      <p className="m-0 max-w-3xl text-[11px] leading-relaxed text-muted">
        Programa ventanas de mantenimiento o congelamientos globales o por servidor. Un congelamiento activo bloquea nuevas solicitudes y aprobaciones; si existen ventanas de mantenimiento, las operaciones solo se permiten dentro de una ventana activa. Root puede usar break-glass de emergencia, siempre auditado. Las fechas se interpretan en tu zona horaria local y se guardan en UTC.
      </p>
    </div>

    <Panel>
      <h4 className="mb-4 text-sm font-semibold text-ink">Programar ventana</h4>
      <form className="grid gap-4" onSubmit={submit}>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Nombre">
            <Input required maxLength={120} value={name} onChange={(event) => setName(event.target.value)} placeholder="Mantenimiento mensual / Congelamiento de fin de año" />
          </Field>
          <Field label="Tipo">
            <Select value={kind} onChange={(event) => setKind(event.target.value as OperationWindowKind)}>
              <option value="maintenance">Mantenimiento</option>
              <option value="freeze">Congelamiento</option>
            </Select>
          </Field>
          <Field label="Alcance">
            <Select value={serverId} onChange={(event) => setServerId(event.target.value)}>
              <option value="">Todos los servidores (global)</option>
              {servers.map((server) => <option key={server.id} value={server.id}>{server.name}</option>)}
            </Select>
          </Field>
          <div className="hidden sm:block" />
          <Field label="Inicio">
            <Input required type="datetime-local" value={startsAt} onChange={(event) => setStartsAt(event.target.value)} />
          </Field>
          <Field label="Fin">
            <Input required type="datetime-local" value={endsAt} onChange={(event) => setEndsAt(event.target.value)} />
          </Field>
        </div>
        {error && <p role="alert" className="m-0 rounded-md border border-[#f0d0c1] bg-[#fff7f3] px-3 py-2 text-[12px] text-[#b55032]">{error}</p>}
        <div><Button type="submit" disabled={saving}>{saving ? "Guardando…" : "Programar ventana"}</Button></div>
      </form>
    </Panel>

    <div className={table.wrap}>
      <table className={table.root}>
        <thead><tr>
          <th className={table.th}>Nombre</th><th className={table.th}>Tipo</th><th className={table.th}>Alcance</th>
          <th className={table.th}>Inicio</th><th className={table.th}>Fin</th><th className={table.th}>Estado</th><th className={table.th} />
        </tr></thead>
        <tbody>
          {windows.map((window) => <tr key={window.id}>
            <td className={table.td}><div className="font-semibold text-ink">{window.name}</div></td>
            <td className={table.td}><Badge tone={window.kind === "freeze" ? "warn" : "brand"}>{window.kind === "freeze" ? "Congelamiento" : "Mantenimiento"}</Badge></td>
            <td className={table.td}>{window.serverName ?? "Global"}</td>
            <td className={table.td}>{formatDate(window.startsAt)}</td>
            <td className={table.td}>{formatDate(window.endsAt)}</td>
            <td className={table.td}><span className={cx("text-[11px] font-semibold", isActive(window) ? "text-brand" : "text-muted")}>{isActive(window) ? "Activa" : "Programada"}</span></td>
            <td className={table.td}><Button variant="outline" disabled={deletingId !== null} onClick={() => remove(window)}>{deletingId === window.id ? "Eliminando…" : "Eliminar"}</Button></td>
          </tr>)}
        </tbody>
      </table>
      {loading && windows.length === 0 && <p role="status" className="p-5 text-sm text-muted">Cargando ventanas…</p>}
      {!loading && windows.length === 0 && <EmptyState title="No hay ventanas programadas" text="Crea una ventana de mantenimiento o un congelamiento para gobernar cuándo se pueden aprobar operaciones." />}
    </div>
  </div>;
}
