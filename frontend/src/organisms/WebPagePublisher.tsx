import { useMemo, useState, type FormEvent } from "react";
import {
  buildWebPageDestination,
  type IisPublishTarget,
  type IisPublishTargetKind,
  type IisPublishTargetsInfo,
  type PublicServer,
  type PublicUser,
  type WebPageResult,
  type WebRootsInfo,
} from "@infraops/contracts";
import { ApiError, request } from "../api";
import { Button, Field, Input, Panel, Select, TextArea } from "../atoms";
import { usePanelResource } from "../hooks/usePanelResource";
import { useFeedback } from "../providers/FeedbackProvider";
import { can } from "../permissions";

const iisKindLabels: Record<IisPublishTargetKind, string> = {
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
  const rootsResource = usePanelResource<{ webRoots: WebRootsInfo }>(
    `/api/servers/${server.id}/web-roots`,
    onExpired,
    "No se pudieron cargar las carpetas permitidas.",
    ["servers"],
  );
  const iisResource = usePanelResource<{ iisTargets: IisPublishTargetsInfo }>(
    server.os === "windows" ? `/api/servers/${server.id}/iis-publish-targets` : null,
    onExpired,
    "No se pudieron consultar los destinos IIS.",
  );
  const rootsInfo = rootsResource.data?.webRoots ?? null;
  const iisInfo = iisResource.data?.iisTargets ?? null;
  const loading = rootsResource.loading || iisResource.loading;

  const [mode, setMode] = useState<"path" | "iis" | null>(null);
  const [root, setRoot] = useState("");
  const [selectedTargetKey, setSelectedTargetKey] = useState("");
  const [subfolder, setSubfolder] = useState("");
  const [fileName, setFileName] = useState("index.html");
  const [html, setHtml] = useState("");
  const [overwrite, setOverwrite] = useState(true);
  const [publishing, setPublishing] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<WebPageResult | null>(null);

  const canUseIis = Boolean(iisInfo?.supported && iisInfo.targets.length > 0);
  const effectiveRoot = root && rootsInfo?.roots.includes(root) ? root : (rootsInfo?.roots[0] ?? "");
  const selectedTarget = useMemo(() => {
    const targets = iisInfo?.targets ?? [];
    return targets.find((target) => targetKey(target) === selectedTargetKey) ?? targets[0] ?? null;
  }, [iisInfo, selectedTargetKey]);
  const effectiveTargetKey = selectedTarget ? targetKey(selectedTarget) : "";
  const effectiveMode = canUseIis && (mode ?? "iis") === "iis" ? "iis" : "path";
  const destination = useMemo(() => {
    if (effectiveMode === "iis" && selectedTarget) {
      return buildWebPageDestination({ os: "windows", basePath: selectedTarget.physicalPath, subfolder, fileName });
    }
    if (!effectiveRoot) return null;
    return buildWebPageDestination({ os: server.os, basePath: effectiveRoot, subfolder, fileName });
  }, [effectiveMode, selectedTarget, effectiveRoot, fileName, server.os, subfolder]);

  if (!can(user, "servers:write")) return null;

  async function publish(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setResult(null);
    if (effectiveMode === "iis" && !selectedTarget) {
      setError("Selecciona un sitio, aplicación o directorio virtual IIS.");
      return;
    }
    if (effectiveMode === "path" && (!effectiveRoot || !destination)) {
      setError("Selecciona una carpeta permitida para publicar la página.");
      return;
    }
    if (destination?.subfolderError) {
      setError(destination.subfolderError);
      return;
    }
    if (!html.trim()) {
      setError("Escribe el contenido HTML de la página.");
      return;
    }
    if (!destination) {
      setError("Selecciona un destino para publicar la página.");
      return;
    }
    setPublishing(true);
    try {
      const endpoint = effectiveMode === "iis" ? "iis-web-pages" : "web-pages";
      const body = effectiveMode === "iis" && selectedTarget
        ? {
          siteName: selectedTarget.siteName,
          targetPath: selectedTarget.targetPath,
          ...(subfolder.trim() ? { subfolder: subfolder.trim() } : {}),
          fileName: destination.fileName,
          html,
          overwrite,
        }
        : {
          directory: destination.directory,
          fileName: destination.fileName,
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

  const visibleError = error || rootsResource.error;

  return <Panel>
    <div className="mb-4">
      <h2 className="mb-1 font-display text-[22px] font-bold tracking-tight text-ink">Publicar página web</h2>
      <p className="m-0 text-[13px] text-muted">Publica una página HTML en una carpeta permitida o directamente en un sitio, aplicación o directorio virtual IIS cuyo <code>physicalPath</code> esté dentro de <code>fileRoots</code>.</p>
    </div>
    {loading && <p role="status" className="text-sm text-muted">Cargando destinos permitidos…</p>}
    {visibleError && <p role="alert" className="mb-3 rounded-lg border border-[#f0d0c1] bg-[#fff7f3] px-3 py-2 text-[12px] text-[#b55032]">{visibleError}</p>}
    {!loading && rootsInfo && !canUseIis && rootsInfo.roots.length === 0 && <p className="text-sm text-muted">No hay rutas permitidas configuradas para este servidor.</p>}
    {!loading && rootsInfo && (rootsInfo.roots.length > 0 || canUseIis) && <form className="grid gap-4" onSubmit={publish}>
      {canUseIis && <Field label="Tipo de destino" hint={iisInfo?.excluded.length ? `${iisInfo.excluded.length} destino(s) IIS excluidos por estar fuera de fileRoots.` : "Puedes publicar en un destino IIS existente o en una carpeta permitida."}>
        <Select value={effectiveMode} onChange={(event) => setMode(event.target.value as "path" | "iis")}>
          <option value="iis">Sitio / aplicación / directorio virtual IIS</option>
          <option value="path">Carpeta permitida (ruta)</option>
        </Select>
      </Field>}
      <div className="grid gap-3 sm:grid-cols-2">
        {effectiveMode === "iis" && selectedTarget ? <>
          <Field label="Destino IIS" hint="Solo se muestran destinos con physicalPath dentro de las rutas permitidas.">
            <Select value={effectiveTargetKey} onChange={(event) => setSelectedTargetKey(event.target.value)}>
              {iisInfo?.targets.map((target) => <option key={targetKey(target)} value={targetKey(target)}>{targetLabel(target)}</option>)}
            </Select>
          </Field>
          <Field label="Ruta física">
            <Input readOnly value={selectedTarget.physicalPath} aria-label="Ruta física del destino IIS" className="font-mono text-[11px]" />
          </Field>
        </> : <>
          <Field label="Carpeta permitida" hint={rootsInfo?.usesDefaults ? "Se muestran las rutas predeterminadas del sistema operativo. Puedes configurarlas en Configuración → Carpetas permitidas." : "Rutas configuradas para este servidor."}>
            <Select value={effectiveRoot} onChange={(event) => setRoot(event.target.value)}>
              {(rootsInfo?.roots ?? []).map((item) => <option key={item} value={item}>{item}</option>)}
            </Select>
          </Field>
          <Field label="Destino">
            <Input readOnly value={destination?.directory || "Selecciona una carpeta"} aria-label="Ruta destino de la página" className="font-mono text-[11px]" />
          </Field>
        </>}
        <Field label="Subcarpeta (opcional)" hint={effectiveMode === "iis" ? "Subcarpeta relativa al physicalPath del destino IIS." : "Relativa a la raíz seleccionada; por ejemplo sitios/mi-pagina."}>
          <Input value={subfolder} onChange={(event) => setSubfolder(event.target.value)} placeholder="sitios/mi-pagina" />
        </Field>
        <Field label="Nombre del archivo" hint="Debe terminar en .html o .htm.">
          <Input value={fileName} onChange={(event) => setFileName(event.target.value)} placeholder="index.html" maxLength={128} />
        </Field>
      </div>
      {selectedTarget?.state && selectedTarget.state !== "started" && <p role="status" className="m-0 rounded-lg border border-[#f0d0c1] bg-[#fff7f3] px-3 py-2 text-[12px] text-[#8a4b2a]">El sitio IIS {selectedTarget.siteName} está en estado {selectedTarget.state}; la página se escribirá, pero necesitarás iniciar el sitio para servirla.</p>}
      <Field label="Archivo destino">
        <Input readOnly value={destination?.path || "Selecciona un destino"} aria-label="Ruta completa del archivo destino" className="font-mono text-[11px]" />
      </Field>
      <Field label="Contenido HTML *" hint="Documento HTML completo (doctype, <html> y </html>), máximo 32000 caracteres.">
        <TextArea required value={html} onChange={(event) => setHtml(event.target.value)} maxLength={32000} rows={10} className="font-mono text-[11px]" placeholder={"<!doctype html>\n<html>\n  <head><meta charset=\"utf-8\"><title>Mi página</title></head>\n  <body><h1>Hola</h1></body>\n</html>"} />
      </Field>
      <label className="flex items-center gap-2 text-[12px] text-muted">
        <input type="checkbox" checked={overwrite} onChange={(event) => setOverwrite(event.target.checked)} className="size-4 accent-[#b66339]" />
        Sobrescribir si el archivo ya existe
      </label>
      {result && <p role="status" className="m-0 rounded-lg bg-brand-soft px-3.5 py-3 text-[13px] text-ink">Página publicada en <code className="font-mono text-[11px] break-all">{result.path}</code> ({result.bytesWritten} bytes){result.siteName ? ` · IIS ${result.siteName}${result.targetPath ?? "/"}${result.kind ? ` (${result.kind})` : ""}` : ""}.</p>}
      <div><Button type="submit" disabled={publishing || !html.trim() || (effectiveMode === "iis" ? !selectedTarget : !destination)}>{publishing ? "Publicando…" : "Publicar página web"}</Button></div>
    </form>}
  </Panel>;
}
