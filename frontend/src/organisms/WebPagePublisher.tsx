import { useEffect, useMemo, useState, type FormEvent } from "react";
import type { PublicServer, PublicUser } from "@infraops/contracts";
import { ApiError, request } from "../api";
import { Button, Field, Input, Panel, Select, TextArea } from "../atoms";
import { useFeedback } from "../providers/FeedbackProvider";
import { can } from "../permissions";

interface WebRootsInfo {
  serverId: string;
  name: string;
  os: "linux" | "windows";
  separator: string;
  configuredRoots: string[];
  roots: string[];
  defaultRoots: string[];
  usesDefaults: boolean;
}

interface WebPageResult {
  serverId: string;
  root: string;
  directory: string;
  fileName: string;
  path: string;
  bytesWritten: number;
  deployed: true;
}

export function WebPagePublisher({ server, user, onExpired }: { server: PublicServer; user: PublicUser; onExpired: () => void }) {
  const { toast } = useFeedback();
  const [rootsInfo, setRootsInfo] = useState<WebRootsInfo | null>(null);
  const [root, setRoot] = useState("");
  const [subfolder, setSubfolder] = useState("");
  const [fileName, setFileName] = useState("index.html");
  const [html, setHtml] = useState("");
  const [overwrite, setOverwrite] = useState(true);
  const [loading, setLoading] = useState(false);
  const [publishing, setPublishing] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<WebPageResult | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError("");
    request<{ webRoots: WebRootsInfo }>(`/api/servers/${server.id}/web-roots`, { signal: controller.signal }).then((response) => {
      if (controller.signal.aborted) return;
      setRootsInfo(response.webRoots);
      setRoot((current) => response.webRoots.roots.includes(current) ? current : (response.webRoots.roots[0] ?? ""));
    }).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.code === "UNAUTHENTICATED") onExpired();
      else setError(failure instanceof Error ? failure.message : "No se pudieron cargar las carpetas permitidas.");
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [server.id, onExpired]);

  const invalidSubfolder = subfolder.split(/[\\/]+/).some((segment) => segment === "." || segment === "..");
  const directory = useMemo(() => {
    if (!rootsInfo || !root) return "";
    const cleaned = subfolder.trim().replace(/^[\\/]+|[\\/]+$/g, "");
    if (!cleaned) return root;
    const normalized = rootsInfo.os === "windows" ? cleaned.replace(/\//g, "\\") : cleaned;
    return `${root.replace(/[\\/]+$/, "")}${rootsInfo.separator}${normalized}`;
  }, [rootsInfo, root, subfolder]);

  if (!can(user, "servers:write")) return null;

  async function publish(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setResult(null);
    if (!root || !directory) {
      setError("Selecciona una carpeta permitida para publicar la página.");
      return;
    }
    if (invalidSubfolder) {
      setError("La subcarpeta no puede contener segmentos . ni ..");
      return;
    }
    if (!html.trim()) {
      setError("Escribe el contenido HTML de la página.");
      return;
    }
    setPublishing(true);
    try {
      const response = await request<{ page: WebPageResult }>(`/api/servers/${server.id}/web-pages`, {
        method: "POST",
        body: JSON.stringify({
          directory,
          fileName: fileName.trim() || "index.html",
          html,
          overwrite,
        }),
      });
      setResult(response.page);
      toast(`Página publicada en ${response.page.path}`);
    } catch (failure) {
      if (failure instanceof ApiError && failure.code === "UNAUTHENTICATED") onExpired();
      else setError(failure instanceof Error ? failure.message : "No se pudo publicar la página web.");
    } finally {
      setPublishing(false);
    }
  }

  return <Panel>
    <div className="mb-4">
      <h2 className="mb-1 font-display text-[22px] font-bold tracking-tight text-ink">Publicar página web</h2>
      <p className="m-0 text-[13px] text-muted">Elige una carpeta dentro de las rutas permitidas del servidor. La carpeta se crea si no existe y la página se escribe como HTML UTF-8; funciona en Windows y Linux.</p>
    </div>
    {loading && <p role="status" className="text-sm text-muted">Cargando carpetas permitidas…</p>}
    {error && <p role="alert" className="mb-3 rounded-lg border border-[#f0d0c1] bg-[#fff7f3] px-3 py-2 text-[12px] text-[#b55032]">{error}</p>}
    {!loading && rootsInfo && rootsInfo.roots.length === 0 && <p className="text-sm text-muted">No hay rutas permitidas configuradas para este servidor.</p>}
    {!loading && rootsInfo && rootsInfo.roots.length > 0 && <form className="grid gap-4" onSubmit={publish}>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Carpeta permitida" hint={rootsInfo.usesDefaults ? "Se muestran las rutas predeterminadas del sistema operativo. Puedes configurarlas en Configuración → Carpetas permitidas." : "Rutas configuradas para este servidor."}>
          <Select value={root} onChange={(event) => setRoot(event.target.value)}>
            {rootsInfo.roots.map((item) => <option key={item} value={item}>{item}</option>)}
          </Select>
        </Field>
        <Field label="Subcarpeta (opcional)" hint="Relativa a la raíz seleccionada; por ejemplo sitios/mi-pagina. Déjala vacía para publicar en la raíz.">
          <Input value={subfolder} onChange={(event) => setSubfolder(event.target.value)} placeholder="sitios/mi-pagina" />
        </Field>
        <Field label="Nombre del archivo" hint="Debe terminar en .html o .htm.">
          <Input value={fileName} onChange={(event) => setFileName(event.target.value)} placeholder="index.html" maxLength={128} />
        </Field>
        <Field label="Destino">
          <Input readOnly value={directory || "Selecciona una carpeta"} aria-label="Ruta destino de la página" className="font-mono text-[11px]" />
        </Field>
      </div>
      <Field label="Contenido HTML *" hint="Documento HTML completo (doctype, <html> y </html>), máximo 32000 caracteres.">
        <TextArea required value={html} onChange={(event) => setHtml(event.target.value)} maxLength={32000} rows={10} className="font-mono text-[11px]" placeholder={"<!doctype html>\n<html>\n  <head><meta charset=\"utf-8\"><title>Mi página</title></head>\n  <body><h1>Hola</h1></body>\n</html>"} />
      </Field>
      <label className="flex items-center gap-2 text-[12px] text-muted">
        <input type="checkbox" checked={overwrite} onChange={(event) => setOverwrite(event.target.checked)} className="size-4 accent-[#b66339]" />
        Sobrescribir si el archivo ya existe
      </label>
      {result && <p role="status" className="m-0 rounded-lg bg-brand-soft px-3.5 py-3 text-[13px] text-ink">Página publicada en <code className="font-mono text-[11px] break-all">{result.path}</code> ({result.bytesWritten} bytes).</p>}
      <div><Button type="submit" disabled={publishing || !html.trim() || !directory}>{publishing ? "Publicando…" : "Publicar página web"}</Button></div>
    </form>}
  </Panel>;
}
