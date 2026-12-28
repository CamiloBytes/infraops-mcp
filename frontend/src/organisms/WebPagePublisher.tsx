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

interface IisPublishTarget {
  kind: "site" | "application" | "virtual_directory";
  siteName: string;
  targetPath: string;
  physicalPath: string;
  state: string | null;
  applicationPool: string | null;
}

interface IisTargetsInfo {
  supported: boolean;
  serverId: string;
  targets: IisPublishTarget[];
  excluded: Array<{ kind: string; siteName: string; targetPath: string; physicalPath: string | null; reason: string }>;
}

interface WebPageResult {
  serverId: string;
  root: string;
  directory: string;
  fileName: string;
  path: string;
  bytesWritten: number;
  deployed: true;
  kind?: string;
  siteName?: string;
  targetPath?: string;
  siteState?: string | null;
  applicationPool?: string | null;
  physicalPath?: string;
}

const iisKindLabels: Record<IisPublishTarget["kind"], string> = {
  site: "Sitio",
  application: "Aplicación",
  virtual_directory: "Directorio virtual",
};

function targetKey(target: IisPublishTarget): string {
  return `${target.kind}:${target.siteName}:${target.targetPath}`;
}

function targetLabel(target: IisPublishTarget): string {
  const sitePath = target.targetPath === "/" ? "raíz" : target.targetPath;
  const state = target.state ? ` · ${target.state}` : "";
  return `${iisKindLabels[target.kind]} ${target.siteName} · ${sitePath} — ${target.physicalPath}${state}`;
}

export function WebPagePublisher({ server, user, onExpired }: { server: PublicServer; user: PublicUser; onExpired: () => void }) {
  const { toast } = useFeedback();
  const [rootsInfo, setRootsInfo] = useState<WebRootsInfo | null>(null);
  const [iisInfo, setIisInfo] = useState<IisTargetsInfo | null>(null);
  const [mode, setMode] = useState<"path" | "iis">("path");
  const [root, setRoot] = useState("");
  const [selectedTargetKey, setSelectedTargetKey] = useState("");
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
    const rootsRequest = request<{ webRoots: WebRootsInfo }>(`/api/servers/${server.id}/web-roots`, { signal: controller.signal });
    const iisRequest = server.os === "windows"
      ? request<{ iisTargets: IisTargetsInfo }>(`/api/servers/${server.id}/iis-publish-targets`, { signal: controller.signal }).catch(() => null)
      : Promise.resolve(null);
    Promise.all([rootsRequest, iisRequest]).then(([rootsResponse, iisResponse]) => {
      if (controller.signal.aborted) return;
      setRootsInfo(rootsResponse.webRoots);
      setRoot((current) => rootsResponse.webRoots.roots.includes(current) ? current : (rootsResponse.webRoots.roots[0] ?? ""));
      const info = iisResponse?.iisTargets ?? null;
      setIisInfo(info);
      if (info?.supported && info.targets.length > 0) {
        setMode("iis");
        setSelectedTargetKey((current) => info.targets.some((target) => targetKey(target) === current) ? current : targetKey(info.targets[0]));
      } else {
        setMode("path");
      }
    }).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.code === "UNAUTHENTICATED") onExpired();
      else setError(failure instanceof Error ? failure.message : "No se pudieron cargar las carpetas permitidas.");
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [server.id, server.os, onExpired]);

  const selectedTarget = useMemo(
    () => iisInfo?.targets.find((target) => targetKey(target) === selectedTargetKey) ?? null,
    [iisInfo, selectedTargetKey],
  );
  const canUseIis = Boolean(iisInfo?.supported && iisInfo.targets.length > 0);

  const invalidSubfolder = subfolder.split(/[\\/]+/).some((segment) => segment === "." || segment === "..");
  const directory = useMemo(() => {
    if (!rootsInfo || !root) return "";
    const cleaned = subfolder.trim().replace(/^[\\/]+|[\\/]+$/g, "");
    if (!cleaned) return root;
    const normalized = rootsInfo.os === "windows" ? cleaned.replace(/\//g, "\\") : cleaned;
    return `${root.replace(/[\\/]+$/, "")}${rootsInfo.separator}${normalized}`;
  }, [rootsInfo, root, subfolder]);
  const iisDestination = useMemo(() => {
    if (!selectedTarget) return "";
    const cleaned = subfolder.trim().replace(/^[\\/]+|[\\/]+$/g, "").replace(/\//g, "\\");
    const directoryPath = cleaned ? `${selectedTarget.physicalPath.replace(/\\+$/, "")}\\${cleaned}` : selectedTarget.physicalPath;
    return `${directoryPath}\\${fileName.trim() || "index.html"}`;
  }, [selectedTarget, subfolder, fileName]);

  if (!can(user, "servers:write")) return null;

  async function publish(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setResult(null);
    if (mode === "iis" && !selectedTarget) {
      setError("Selecciona un sitio, aplicación o directorio virtual IIS.");
      return;
    }
    if (mode === "path" && (!root || !directory)) {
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
      const endpoint = mode === "iis" ? "iis-web-pages" : "web-pages";
      const body = mode === "iis" && selectedTarget
        ? {
          siteName: selectedTarget.siteName,
          targetPath: selectedTarget.targetPath,
          ...(subfolder.trim() ? { subfolder: subfolder.trim() } : {}),
          fileName: fileName.trim() || "index.html",
          html,
          overwrite,
        }
        : {
          directory,
          fileName: fileName.trim() || "index.html",
          html,
          overwrite,
        };
      const response = await request<{ page: WebPageResult }>(`/api/servers/${server.id}/${endpoint}`, {
        method: "POST",
        body: JSON.stringify(body),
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

  const destination = mode === "iis" ? iisDestination : directory;

  return <Panel>
    <div className="mb-4">
      <h2 className="mb-1 font-display text-[22px] font-bold tracking-tight text-ink">Publicar página web</h2>
      <p className="m-0 text-[13px] text-muted">Publica una página HTML en una carpeta permitida o directamente en un sitio, aplicación o directorio virtual IIS cuyo <code>physicalPath</code> esté dentro de <code>fileRoots</code>.</p>
    </div>
    {loading && <p role="status" className="text-sm text-muted">Cargando destinos permitidos…</p>}
    {error && <p role="alert" className="mb-3 rounded-lg border border-[#f0d0c1] bg-[#fff7f3] px-3 py-2 text-[12px] text-[#b55032]">{error}</p>}
    {!loading && rootsInfo && !canUseIis && rootsInfo.roots.length === 0 && <p className="text-sm text-muted">No hay rutas permitidas configuradas para este servidor.</p>}
    {!loading && rootsInfo && (rootsInfo.roots.length > 0 || canUseIis) && <form className="grid gap-4" onSubmit={publish}>
      {canUseIis && <Field label="Tipo de destino" hint={iisInfo?.excluded.length ? `${iisInfo.excluded.length} destino(s) IIS excluidos por estar fuera de fileRoots.` : "Puedes publicar en un destino IIS existente o en una carpeta permitida."}>
        <Select value={mode} onChange={(event) => setMode(event.target.value as "path" | "iis")}>
          <option value="iis">Sitio / aplicación / directorio virtual IIS</option>
          <option value="path">Carpeta permitida (ruta)</option>
        </Select>
      </Field>}
      <div className="grid gap-3 sm:grid-cols-2">
        {mode === "iis" && selectedTarget ? <>
          <Field label="Destino IIS" hint="Solo se muestran destinos con physicalPath dentro de las rutas permitidas.">
            <Select value={selectedTargetKey} onChange={(event) => setSelectedTargetKey(event.target.value)}>
              {iisInfo?.targets.map((target) => <option key={targetKey(target)} value={targetKey(target)}>{targetLabel(target)}</option>)}
            </Select>
          </Field>
          <Field label="Ruta física">
            <Input readOnly value={selectedTarget.physicalPath} aria-label="Ruta física del destino IIS" className="font-mono text-[11px]" />
          </Field>
        </> : <>
          <Field label="Carpeta permitida" hint={rootsInfo?.usesDefaults ? "Se muestran las rutas predeterminadas del sistema operativo. Puedes configurarlas en Configuración → Carpetas permitidas." : "Rutas configuradas para este servidor."}>
            <Select value={root} onChange={(event) => setRoot(event.target.value)}>
              {(rootsInfo?.roots ?? []).map((item) => <option key={item} value={item}>{item}</option>)}
            </Select>
          </Field>
          <Field label="Destino">
            <Input readOnly value={directory || "Selecciona una carpeta"} aria-label="Ruta destino de la página" className="font-mono text-[11px]" />
          </Field>
        </>}
        <Field label="Subcarpeta (opcional)" hint={mode === "iis" ? "Subcarpeta relativa al physicalPath del destino IIS." : "Relativa a la raíz seleccionada; por ejemplo sitios/mi-pagina."}>
          <Input value={subfolder} onChange={(event) => setSubfolder(event.target.value)} placeholder="sitios/mi-pagina" />
        </Field>
        <Field label="Nombre del archivo" hint="Debe terminar en .html o .htm.">
          <Input value={fileName} onChange={(event) => setFileName(event.target.value)} placeholder="index.html" maxLength={128} />
        </Field>
      </div>
      {selectedTarget?.state && selectedTarget.state !== "started" && <p role="status" className="m-0 rounded-lg border border-[#f0d0c1] bg-[#fff7f3] px-3 py-2 text-[12px] text-[#8a4b2a]">El sitio IIS {selectedTarget.siteName} está en estado {selectedTarget.state}; la página se escribirá, pero necesitarás iniciar el sitio para servirla.</p>}
      <Field label="Archivo destino">
        <Input readOnly value={destination || "Selecciona un destino"} aria-label="Ruta completa del archivo destino" className="font-mono text-[11px]" />
      </Field>
      <Field label="Contenido HTML *" hint="Documento HTML completo (doctype, <html> y </html>), máximo 32000 caracteres.">
        <TextArea required value={html} onChange={(event) => setHtml(event.target.value)} maxLength={32000} rows={10} className="font-mono text-[11px]" placeholder={"<!doctype html>\n<html>\n  <head><meta charset=\"utf-8\"><title>Mi página</title></head>\n  <body><h1>Hola</h1></body>\n</html>"} />
      </Field>
      <label className="flex items-center gap-2 text-[12px] text-muted">
        <input type="checkbox" checked={overwrite} onChange={(event) => setOverwrite(event.target.checked)} className="size-4 accent-[#b66339]" />
        Sobrescribir si el archivo ya existe
      </label>
      {result && <p role="status" className="m-0 rounded-lg bg-brand-soft px-3.5 py-3 text-[13px] text-ink">Página publicada en <code className="font-mono text-[11px] break-all">{result.path}</code> ({result.bytesWritten} bytes){result.siteName ? ` · IIS ${result.siteName}${result.targetPath ?? "/"}${result.kind ? ` (${result.kind})` : ""}` : ""}.</p>}
      <div><Button type="submit" disabled={publishing || !html.trim() || (mode === "iis" ? !selectedTarget : !directory)}>{publishing ? "Publicando…" : "Publicar página web"}</Button></div>
    </form>}
  </Panel>;
}
