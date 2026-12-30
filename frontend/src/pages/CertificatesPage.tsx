import { useCallback, useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { request, ApiError } from "../api";
import { can } from "../permissions";
import { Button, ButtonLink } from "../atoms";
import { cx } from "../ui";
import type { PublicUser } from "@infraops/contracts";
import { useRealtimeInvalidation, type SessionFeedback } from "../hooks";

const certificateFormSchema = z.object({
  cert: z.string().min(1, "El certificado es obligatorio."),
  key: z.string().min(1, "La clave privada es obligatoria."),
});

type CertificateFormValues = z.infer<typeof certificateFormSchema>;

type CertificateStatus = {
  configured: boolean;
  certFile: string | null;
  keyFile: string | null;
  issuer: string | null;
  expiresAt: string | null;
  san: string[];
  mode: string;
};

export function CertificatesPage({ user, feedback }: { user: PublicUser; feedback: SessionFeedback }) {
  const allowed = can(user, "settings:manage");
  const [status, setStatus] = useState<CertificateStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [saveLoading, setSaveLoading] = useState(false);
  const [message, setMessage] = useState<{ text: string; error?: boolean } | null>(null);

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<CertificateFormValues>({
    resolver: zodResolver(certificateFormSchema),
    defaultValues: { cert: "", key: "" },
  });

  const loadStatus = useCallback(async () => {
    setLoading(true);
    try {
      const data = await request<CertificateStatus>("/api/settings/certificates");
      setStatus(data);
      setMessage(null);
    } catch (error) {
      if (error instanceof ApiError && error.code === "FORBIDDEN") {
        feedback.onExpired();
      } else {
        setMessage({ text: error instanceof Error ? error.message : "No se pudo leer el estado del certificado.", error: true });
      }
    } finally {
      setLoading(false);
    }
  }, [feedback]);

  useEffect(() => {
    if (!allowed) return;
    loadStatus().catch(() => undefined);
  }, [allowed, loadStatus]);
  useRealtimeInvalidation(["settings"], () => { loadStatus().catch(() => undefined); }, allowed);

  if (!allowed) {
    return (
      <div className="flex flex-col items-center justify-center py-20 text-center">
        <h2 className="text-xl font-bold text-ink mb-2">Acceso denegado</h2>
        <p className="text-muted max-w-xs">
          Tu cuenta no tiene el permiso <code className="font-mono">settings:manage</code> para gestionar certificados.
        </p>
      </div>
    );
  }

  const onSubmit = async (values: CertificateFormValues) => {
    setSaveLoading(true);
    setMessage(null);
    try {
      await request<{ ok: boolean; certFile: string; keyFile: string }>("/api/settings/certificates", {
        method: "POST",
        body: JSON.stringify(values),
      });
      setMessage({ text: "Certificado aplicado correctamente. Se usará en el próximo reinicio de HTTPS." });
      await loadStatus();
    } catch (error) {
      if (error instanceof ApiError && error.code === "FORBIDDEN") {
        feedback.onExpired();
      } else {
        setMessage({ text: error instanceof Error ? error.message : "No se pudo aplicar el certificado.", error: true });
      }
    } finally {
      setSaveLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-[#f8faf9] p-4 rounded-xl border border-line">
        <h3 className="text-sm font-semibold text-ink mb-2">Certificados TLS</h3>
        <p className="text-[11px] text-muted mb-4">
          Sube o pega tu certificado y clave privada PEM. La clave se guarda con permisos restrictivos (0600) y nunca se muestra por pantalla.
        </p>
        {status && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-[11px]">
            <div className="bg-paper p-3 rounded border border-line">
              <div className="text-[10px] text-muted uppercase tracking-wider">Configurado</div>
              <div className={cx("font-mono", status.configured ? "text-brand" : "text-muted")}>{status.configured ? "Sí" : "No"}</div>
            </div>
            <div className="bg-paper p-3 rounded border border-line">
              <div className="text-[10px] text-muted uppercase tracking-wider">Modo</div>
              <div className="font-mono text-muted">{status.mode}</div>
            </div>
            <div className="bg-paper p-3 rounded border border-line">
              <div className="text-[10px] text-muted uppercase tracking-wider">Emisor</div>
              <div className="font-mono text-muted truncate">{status.issuer ?? "—"}</div>
            </div>
            <div className="bg-paper p-3 rounded border border-line">
              <div className="text-[10px] text-muted uppercase tracking-wider">Expira</div>
              <div className="font-mono text-muted">{status.expiresAt ?? "—"}</div>
            </div>
            <div className="bg-paper p-3 rounded border border-line col-span-2">
              <div className="text-[10px] text-muted uppercase tracking-wider">SAN</div>
              <div className="font-mono text-muted truncate">{status.san.length ? status.san.join(", ") : "—"}</div>
            </div>
          </div>
        )}
      </div>

      <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
        <div>
          <label className="block text-[11px] font-semibold text-ink mb-1">Certificado (PEM)</label>
          <p className="text-[10px] text-muted mb-2">Contenido del archivo .crt o .pem del certificado.</p>
          <textarea
            {...register("cert")}
            rows={6}
            className={cx("min-h-[44px] w-full rounded-lg border border-line bg-paper px-2.5 py-2 text-[13px] font-normal text-ink font-mono", errors.cert && "border-[#fca5a5]")}
            placeholder="-----BEGIN CERTIFICATE-----"
          />
          {errors.cert && <p className="text-[10px] text-[#b55032] mt-1" role="alert">{errors.cert.message}</p>}
        </div>
        <div>
          <label className="block text-[11px] font-semibold text-ink mb-1">Clave privada (PEM)</label>
          <p className="text-[10px] text-muted mb-2">Contenido del archivo .key. Se guarda con permisos 0600 y nunca se revela por pantalla.</p>
          <textarea
            {...register("key")}
            rows={6}
            className={cx("min-h-[44px] w-full rounded-lg border border-line bg-paper px-2.5 py-2 text-[13px] font-normal text-ink font-mono", errors.key && "border-[#fca5a5]")}
            placeholder="-----BEGIN PRIVATE KEY-----"
          />
          {errors.key && <p className="text-[10px] text-[#b55032] mt-1" role="alert">{errors.key.message}</p>}
        </div>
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
        <Button type="submit" disabled={saveLoading} variant="primary">
          {saveLoading ? "Aplicando…" : "Aplicar certificado"}
        </Button>
        <ButtonLink to="/" variant="text">
          Volver al resumen
        </ButtonLink>
      </form>

      {loading && <p role="status" className="p-4 text-sm text-muted">Cargando estado del certificado…</p>}
    </div>
  );
}
