import { useState, type FormEvent } from "react";
import { Badge, Button, Field, TextArea } from "../atoms";
import type { FileRootServer } from "../hooks";
import { useFeedback } from "../providers/FeedbackProvider";
import { parseFileRootsText } from "../validation";

const osLabel: Record<FileRootServer["os"], string> = {
  linux: "Linux",
  windows: "Windows",
};

export function FileRootCard({ server, saving, onSave, onReset }: {
  server: FileRootServer;
  saving: boolean;
  onSave: (server: FileRootServer, roots: string[]) => Promise<boolean>;
  onReset: (server: FileRootServer) => Promise<boolean>;
}) {
  const [draft, setDraft] = useState(server.usesDefaults ? "" : server.fileRoots.join("\n"));
  const [localError, setLocalError] = useState("");
  const { confirm } = useFeedback();

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving) return;
    const parsed = parseFileRootsText(draft, server.os);
    if ("error" in parsed) {
      setLocalError(parsed.error);
      return;
    }
    setLocalError("");
    await onSave(server, parsed.roots);
  }

  async function reset() {
    if (saving || server.usesDefaults) return;
    const confirmed = await confirm({
      title: "¿Restablecer rutas predeterminadas?",
      description: `Se eliminarán las rutas personalizadas de ${server.name} y se usarán las predeterminadas de ${osLabel[server.os]}.`,
      confirmLabel: "Restablecer",
      tone: "danger",
    });
    if (!confirmed) return;
    setLocalError("");
    await onReset(server);
  }

  return (
    <article className="rounded-2xl border border-line bg-paper p-5 shadow-[0_5px_18px_rgba(17,52,53,0.035)]">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="m-0 font-display text-lg font-bold tracking-tight text-ink">{server.name}</h3>
            <Badge tone={server.usesDefaults ? "neutral" : "brand"}>{server.usesDefaults ? "Predeterminadas" : "Personalizadas"}</Badge>
          </div>
          <p className="mt-1 break-all text-[11px] text-muted">
            {server.host} · {osLabel[server.os]} · {server.connector === "winrm" ? "WinRM sobre TLS" : "SSH"}
          </p>
        </div>
        <span className="font-mono text-[10px] text-muted">{server.effectiveFileRoots.length} ruta(s) activa(s)</span>
      </div>

      <div className="mt-4 rounded-xl border border-line bg-[#f8faf9] p-3">
        <p className="m-0 text-[10px] font-semibold uppercase tracking-wide text-muted">Rutas efectivas</p>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {server.effectiveFileRoots.map((root) => (
            <code key={root} className="max-w-full break-all rounded-md border border-line bg-paper px-2 py-1 font-mono text-[11px] text-ink">
              {root}
            </code>
          ))}
        </div>
      </div>

      <form onSubmit={submit} className="mt-4 space-y-3">
        <Field
          label="Rutas permitidas (una por línea)"
          hint={`Máximo 20 rutas. Déjalo vacío para usar las predeterminadas de ${osLabel[server.os]}.`}
          error={localError || undefined}
        >
          <TextArea
            rows={3}
            value={draft}
            disabled={saving}
            spellCheck={false}
            placeholder={server.defaultFileRoots.join("\n")}
            onChange={(event) => {
              setDraft(event.target.value);
              if (localError) setLocalError("");
            }}
            className="min-h-[94px] font-mono text-[12px]"
          />
        </Field>
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="outline" disabled={saving || server.usesDefaults} onClick={async () => { await reset(); }}>
            Usar predeterminadas
          </Button>
          <Button type="submit" disabled={saving}>{saving ? "Guardando…" : "Guardar rutas"}</Button>
        </div>
      </form>
    </article>
  );
}
