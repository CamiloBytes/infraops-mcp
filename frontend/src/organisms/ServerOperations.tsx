import { useEffect, useMemo, useState, type FormEvent } from "react";
import type { OperationCatalogEntry, OperationParamsProperty, PublicServer, PublicUser } from "@infraops/contracts";
import { ApiError, request } from "../api";
import { Button, Field, Input, Panel, Select, TextArea } from "../atoms";
import { can } from "../permissions";
import { useFeedback } from "../providers/FeedbackProvider";

const fieldLabels: Record<string, string> = {
  ruleName: "Nombre",
  enabled: "Estado",
  taskName: "Nombre de la tarea",
  taskPath: "Ruta de la tarea",
  serviceName: "Nombre del servicio",
  action: "Acción",
  startupType: "Tipo de inicio",
  direction: "Dirección",
  protocol: "Protocolo",
  localPort: "Puerto local (opcional)",
  profile: "Perfil",
  group: "Grupo local",
  member: "Usuario local",
  key: "Parámetro",
  value: "Valor",
  unitName: "Unidad systemd",
};

const optionLabels: Record<string, string> = {
  start: "Iniciar",
  stop: "Detener",
  restart: "Reiniciar",
  reload: "Recargar",
  automatic: "Automática",
  manual: "Manual",
  disabled: "Deshabilitada",
  inbound: "Entrante",
  outbound: "Saliente",
  allow: "Permitir",
  block: "Bloquear",
  tcp: "TCP",
  udp: "UDP",
  icmpv4: "ICMPv4",
  any: "Todos",
  domain: "Dominio",
  private: "Privada",
  public: "Pública",
  remote_desktop_users: "Usuarios de escritorio remoto",
  remote_management_users: "Usuarios de administración remota",
};

const riskLabels: Record<OperationCatalogEntry["risk"], string> = {
  read: "Lectura",
  change_reversible: "Cambio reversible",
  change_critical: "Cambio crítico",
};

function fieldLabel(name: string) {
  return fieldLabels[name] ?? name.replace(/([a-z])([A-Z])/g, "$1 $2");
}

function initialValues(operation: OperationCatalogEntry | undefined): Record<string, string> {
  if (!operation) return {};
  const values: Record<string, string> = {};
  for (const [name, property] of Object.entries(operation.paramsSchema.properties)) {
    if (property.enum?.length) values[name] = property.enum[0];
    else if (property.type === "boolean") values[name] = "true";
    else values[name] = "";
  }
  return values;
}

function inputFor(name: string, property: OperationParamsProperty, value: string, required: boolean, onChange: (value: string) => void) {
  if (property.enum?.length) {
    return <Select required={required} value={value} onChange={(event) => onChange(event.target.value)}>
      {property.enum.map((option) => <option key={option} value={option}>{optionLabels[option] ?? option}</option>)}
    </Select>;
  }
  if (property.type === "boolean") {
    return <Select required={required} value={value} onChange={(event) => onChange(event.target.value)}>
      <option value="true">Sí</option>
      <option value="false">No</option>
    </Select>;
  }
  return <Input required={required} value={value} maxLength={property.maxLength} placeholder={property.pattern ? "Valor validado" : undefined}
    onChange={(event) => onChange(event.target.value)} />;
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
    setValues(initialValues(selected));
    setLastRequestId(undefined);
  }, [selected]);

  if (!canRequest) return null;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected) return;
    const required = new Set(selected.paramsSchema.required ?? []);
    const params: Record<string, unknown> = {};
    for (const [name, property] of Object.entries(selected.paramsSchema.properties)) {
      const raw = values[name] ?? "";
      if (property.type === "boolean") params[name] = raw === "true";
      else if (property.enum?.length) params[name] = raw;
      else if (required.has(name) || raw.trim() !== "") params[name] = raw.trim();
    }
    setSubmitting(true);
    setLastRequestId(undefined);
    try {
      const response = await request<{ operation: { id: string } }>("/api/operations", {
        method: "POST",
        body: JSON.stringify({
          operationId: selected.id,
          serverId: server.id,
          params,
          justification: justification.trim(),
          ticket: ticket.trim(),
          ...(user.role === "root" && breakGlass ? { breakGlass: true } : {}),
        }),
      });
      setLastRequestId(response.operation.id);
      setValues(initialValues(selected));
      setJustification("");
      setTicket("");
      setBreakGlass(false);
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
        <p className="m-0 mt-1">{riskLabels[selected.risk]} · Aprobación obligatoria · Timeout {Math.round(selected.timeoutMs / 1000)} s{selected.supportsRollback === false ? " · Sin rollback automático" : ""}</p>
      </div>}
      {selected && <div className="grid gap-3 sm:grid-cols-2">
        {Object.entries(selected.paramsSchema.properties).map(([name, property]) => {
          const required = (selected.paramsSchema.required ?? []).includes(name);
          return <Field key={name} label={`${fieldLabel(name)}${required ? " *" : ""}`}>
            {inputFor(name, property, values[name] ?? "", required, (value) => setValues((current) => ({ ...current, [name]: value })))}
          </Field>;
        })}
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
        <input type="checkbox" className="mt-0.5 size-4 accent-[#b66339]" checked={breakGlass} onChange={(event) => setBreakGlass(event.target.checked)} />
        <span><strong className="block text-ink">Usar break-glass (solo emergencia)</strong>Permite solicitar la operación durante un congelamiento o fuera de una ventana de mantenimiento. Queda auditado como uso de emergencia de Root.</span>
      </label>}
      {lastRequestId && <p role="status" className="m-0 rounded-lg bg-brand-soft px-3.5 py-3 text-[13px] text-ink">Solicitud creada y pendiente en <strong>Aprobaciones</strong> (referencia {lastRequestId.slice(0, 8)}).</p>}
      <div><Button type="submit" disabled={submitting || !selected || !justification.trim() || !ticket.trim()}>{submitting ? "Enviando…" : "Solicitar aprobación"}</Button></div>
    </form>}
  </Panel>;
}
