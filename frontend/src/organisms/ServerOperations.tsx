import { useEffect, useMemo, useState, type FormEvent } from "react";
import type { OperationCatalogEntry, PublicServer, PublicUser } from "@infraops/contracts";
import { ApiError, request } from "../api";
import { Badge, Button, Field, Input, Panel, Select, TextArea } from "../atoms";
import { buildOperationParams, formatOperationValue, initialOperationValues, operationFormFields, operationOptionLabel, operationRiskLabels } from "../operations";
import { can } from "../permissions";
import { useFeedback } from "../providers/FeedbackProvider";

function inputFor(
  field: ReturnType<typeof operationFormFields>[number],
  value: string,
  onChange: (value: string) => void,
) {
  if (field.kind === "select") {
    return <Select required={field.required} value={value} onChange={(event) => onChange(event.target.value)}>
      {(field.property.enum ?? []).map((option) => <option key={option} value={option}>{operationOptionLabel(option)}</option>)}
    </Select>;
  }
  if (field.kind === "boolean") {
    return <Select required={field.required} value={value} onChange={(event) => onChange(event.target.value)}>
      <option value="true">Sí</option>
      <option value="false">No</option>
    </Select>;
  }
  if (field.kind === "list") {
    return <TextArea required={field.required} value={value} placeholder={field.placeholder}
      onChange={(event) => onChange(event.target.value)} />;
  }
  if (field.kind === "number") {
    return <Input required={field.required} type="number" step={1} min={field.property.minimum} max={field.property.maximum}
      value={value} placeholder={field.placeholder} onChange={(event) => onChange(event.target.value)} />;
  }
  if (field.kind === "password") {
    return <Input required={field.required} type="password" autoComplete="new-password" value={value}
      minLength={field.property.minLength} maxLength={field.property.maxLength}
      onChange={(event) => onChange(event.target.value)} />;
  }
  return <Input required={field.required} value={value} maxLength={field.property.maxLength} placeholder={field.placeholder}
    onChange={(event) => onChange(event.target.value)} />;
}

interface OperationPreview {
  dryRun: true;
  operationId: string;
  version: number;
  title: string;
  risk: OperationCatalogEntry["risk"];
  summary: string;
  target: string;
  before: unknown;
  requested: unknown;
  impact: { before: unknown; requested: unknown };
  warnings: string[];
  requiredApprovals: number;
  supportsRollback: boolean;
  maxOutputBytes: number;
}

export function ServerOperations({ server, user, onExpired }: { server: PublicServer; user: PublicUser; onExpired: () => void }) {
  const { toast } = useFeedback();
  const canRequest = can(user, "actions:request") && can(user, "servers:read");
  const [catalog, setCatalog] = useState<OperationCatalogEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [catalogError, setCatalogError] = useState<string>();
  const [selectedId, setSelectedId] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  const [justification, setJustification] = useState("");
  const [ticket, setTicket] = useState("");
  const [breakGlass, setBreakGlass] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [lastRequestId, setLastRequestId] = useState<string>();
  const [preview, setPreview] = useState<OperationPreview | null>(null);
  const [previewError, setPreviewError] = useState<string>();
  const [previewing, setPreviewing] = useState(false);

  useEffect(() => {
    if (!canRequest) return;
    const controller = new AbortController();
    setLoading(true);
    setCatalogError(undefined);
    request<{ operations: OperationCatalogEntry[] }>("/api/operations/catalog", { signal: controller.signal }).then((response) => {
      if (controller.signal.aborted) return;
      const available = response.operations.filter((operation) => operation.allowed && operation.os === server.os && operation.connector === server.connector);
      setCatalog(available);
      setSelectedId(available[0]?.id ?? "");
    }).catch((error: unknown) => {
      if (controller.signal.aborted) return;
      if (error instanceof ApiError && error.code === "UNAUTHENTICATED") onExpired();
      else setCatalogError(error instanceof Error ? error.message : "No se pudo consultar el catálogo de operaciones.");
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [canRequest, onExpired, server.connector, server.os]);

  const selected = useMemo(() => catalog.find((operation) => operation.id === selectedId), [catalog, selectedId]);
  useEffect(() => {
    setValues(initialOperationValues(selected));
    setLastRequestId(undefined);
    setPreview(null);
    setPreviewError(undefined);
  }, [selected]);

  if (!canRequest) return null;

  function clearPreview() {
    setPreview(null);
    setPreviewError(undefined);
  }

  async function runPreview() {
    if (!selected) return;
    const built = buildOperationParams(selected, values);
    if (!built.ok) {
      setPreview(null);
      setPreviewError(built.message);
      return;
    }
    setPreviewing(true);
    setPreviewError(undefined);
    try {
      const response = await request<{ preview: OperationPreview }>("/api/operations/preview", {
        method: "POST",
        body: JSON.stringify({
          operationId: selected.id,
          serverId: server.id,
          params: built.params,
          ...(user.role === "root" && breakGlass ? { breakGlass: true } : {}),
        }),
      });
      setPreview(response.preview);
    } catch (error) {
      if (error instanceof ApiError && error.code === "UNAUTHENTICATED") onExpired();
      else setPreviewError(error instanceof Error ? error.message : "No se pudo calcular la vista previa");
      setPreview(null);
    } finally {
      setPreviewing(false);
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected) return;
    const built = buildOperationParams(selected, values);
    if (!built.ok) {
      toast(built.message, { tone: "error" });
      return;
    }
    setSubmitting(true);
    setLastRequestId(undefined);
    try {
      const response = await request<{ operation: { id: string } }>("/api/operations", {
        method: "POST",
        body: JSON.stringify({
          operationId: selected.id,
          serverId: server.id,
          params: built.params,
          justification: justification.trim(),
          ticket: ticket.trim(),
          ...(user.role === "root" && breakGlass ? { breakGlass: true } : {}),
        }),
      });
      setLastRequestId(response.operation.id);
      setValues(initialOperationValues(selected));
      setJustification("");
      setTicket("");
      setBreakGlass(false);
      clearPreview();
      toast("Solicitud de operación enviada para aprobación", { tone: "success" });
    } catch (error) {
      if (error instanceof ApiError && error.code === "UNAUTHENTICATED") onExpired();
      else toast(error instanceof Error ? error.message : "No se pudo solicitar la operación", { tone: "error" });
    } finally {
      setSubmitting(false);
    }
  }

  return <Panel>
    <div className="mb-4">
      <h2 className="mb-1 font-display text-[22px] font-bold tracking-tight text-ink">Operaciones controladas</h2>
      <p className="m-0 text-[13px] text-muted">Solicita un cambio enumerado; otra persona autorizada debe aprobarlo antes de ejecutarse.</p>
    </div>
    {loading && <p role="status" className="text-sm text-muted">Cargando catálogo…</p>}
    {catalogError && <p role="alert" className="text-sm text-[#a34435]">{catalogError}</p>}
    {!loading && !catalogError && !catalog.length && <p className="text-sm text-muted">No hay operaciones controladas disponibles para este servidor.</p>}
    {!loading && !catalogError && catalog.length > 0 && <form className="grid gap-4" onSubmit={submit}>
      <Field label="Operación">
        <Select value={selectedId} onChange={(event) => setSelectedId(event.target.value)}>
          {catalog.map((operation) => <option key={operation.id} value={operation.id}>{operation.title}</option>)}
        </Select>
      </Field>
      {selected && <div className="rounded-xl bg-brand-soft px-4 py-3 text-[12px] leading-relaxed text-muted">
        <p className="m-0 text-ink">{selected.description}</p>
        <p className="m-0 mt-1">{operationRiskLabels[selected.risk]} · {selected.requiredApprovals > 1 ? `${selected.requiredApprovals} aprobaciones requeridas` : "Aprobación obligatoria"} · Timeout {Math.round(selected.timeoutMs / 1000)} s · Salida máx. {Math.round(selected.maxOutputBytes / 1024)} KiB{selected.supportsRollback === false ? " · Sin rollback automático" : ""}{selected.idempotent === false ? " · No idempotente" : ""}</p>
        {selected.warnings.length > 0 && <ul className="m-0 mt-2 list-disc space-y-0.5 pl-4 text-[11px] text-[#7a5b24]">
          {selected.warnings.map((warning) => <li key={warning}>{warning}</li>)}
        </ul>}
        {selected.examples[0] && <details className="mt-2 text-[11px]">
          <summary className="cursor-pointer font-semibold text-brand">Ver ejemplo de parámetros</summary>
          <code className="mt-1 block break-all rounded-md bg-paper px-2 py-1.5 text-[11px] text-ink">{JSON.stringify(selected.examples[0])}</code>
        </details>}
      </div>}
      {selected && <div className="grid gap-3 sm:grid-cols-2">
        {operationFormFields(selected).map((field) => (
          <Field key={field.name} label={`${field.label}${field.required ? " *" : ""}`} hint={field.hint}>
            {inputFor(field, values[field.name] ?? "", (value) => { clearPreview(); setValues((current) => ({ ...current, [field.name]: value })); })}
          </Field>
        ))}
      </div>}
      {selected && <div className="grid gap-3 sm:grid-cols-[2fr_1fr]">
        <Field label="Justificación" hint="Obligatoria. Motivo y alcance del cambio para quien debe aprobarlo.">
          <TextArea required maxLength={500} value={justification} onChange={(event) => setJustification(event.target.value)} placeholder="Describe el objetivo y el alcance del cambio" />
        </Field>
        <Field label="Ticket o referencia" hint="Obligatorio. Letras, números, guiones, puntos, barras o guion bajo.">
          <Input required maxLength={100} value={ticket} onChange={(event) => setTicket(event.target.value)} placeholder="INC-1234" />
        </Field>
      </div>}
      {selected && user.role === "root" && <label className="flex items-start gap-2.5 rounded-xl border border-line bg-paper px-3.5 py-3 text-[12px] text-muted">
        <input type="checkbox" className="mt-0.5 size-4 accent-[#b66339]" checked={breakGlass} onChange={(event) => { clearPreview(); setBreakGlass(event.target.checked); }} />
        <span><strong className="block text-ink">Usar break-glass (solo emergencia)</strong>Permite solicitar la operación durante un congelamiento o fuera de una ventana de mantenimiento. Queda auditado como uso de emergencia de Root.</span>
      </label>}
      {previewError && <p role="alert" className="m-0 rounded-lg border border-[#f0d0c1] bg-[#fff7f3] px-3.5 py-3 text-[12px] text-[#b55032]">{previewError}</p>}
      {preview && <div className="rounded-xl border border-line bg-paper p-4 text-[12px] text-muted" aria-label="Vista previa de impacto">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <strong className="text-ink">Vista previa del impacto</strong>
          <Badge tone="warn">{preview.requiredApprovals > 1 ? `${preview.requiredApprovals} aprobaciones` : "1 aprobación"}</Badge>
        </div>
        <p className="m-0 font-semibold text-ink">{preview.summary}</p>
        <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5">
          <dt className="font-semibold">Recurso</dt><dd className="m-0 break-all font-mono text-[11px]">{preview.target}</dd>
          <dt className="font-semibold">Antes</dt><dd className="m-0 break-all">{formatOperationValue(preview.before)}</dd>
          <dt className="font-semibold">Solicitado</dt><dd className="m-0 break-all">{formatOperationValue(preview.requested)}</dd>
          <dt className="font-semibold">Rollback</dt><dd className="m-0">{preview.supportsRollback ? "Disponible" : "No automático"}</dd>
        </dl>
        {preview.warnings.length > 0 && <ul className="mb-0 mt-2 list-disc space-y-0.5 pl-4 text-[11px] text-[#7a5b24]">{preview.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul>}
      </div>}
      {lastRequestId && <p role="status" className="m-0 rounded-lg bg-brand-soft px-3.5 py-3 text-[13px] text-ink">Solicitud creada y pendiente en <strong>Aprobaciones</strong> (referencia {lastRequestId.slice(0, 8)}).</p>}
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" onClick={runPreview} disabled={previewing || submitting || !selected}>{previewing ? "Calculando…" : "Vista previa"}</Button>
        <Button type="submit" disabled={submitting || !selected || !justification.trim() || !ticket.trim()}>{submitting ? "Enviando…" : "Solicitar aprobación"}</Button>
      </div>
    </form>}
  </Panel>;
}
