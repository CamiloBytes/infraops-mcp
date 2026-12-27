import type { PublicUser } from "@infraops/contracts";
import { motion } from "motion/react";
import { BackButton, Button, Skeleton } from "../atoms";
import { EmptyState } from "../molecules";
import { FileRootCard } from "../organisms";
import { can } from "../permissions";
import { useFileRoots, type SessionFeedback } from "../hooks";
import { listItemMotion } from "../motion";

export function FileRootsPage({ user, feedback }: { user: PublicUser; feedback: SessionFeedback }) {
  const allowed = can(user, "settings:manage") && can(user, "servers:write");
  const { servers, loading, savingIds, error, message, reload, saveRoots, resetRoots } = useFileRoots(allowed, feedback);

  if (!allowed) {
    return (
      <div className="flex flex-col items-center justify-center py-20 text-center">
        <h2 className="mb-2 text-xl font-bold text-ink">Acceso denegado</h2>
        <p className="max-w-md text-muted">
          Tu cuenta necesita los permisos <code className="font-mono">settings:manage</code> y <code className="font-mono">servers:write</code> para configurar las carpetas permitidas.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <BackButton to="/configuracion">Volver a Certificados</BackButton>
      <div className="rounded-xl border border-line bg-[#f8faf9] p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="mb-1 text-sm font-semibold text-ink">Carpetas permitidas para archivos</h3>
            <p className="m-0 max-w-3xl text-[11px] leading-relaxed text-muted">
              Define desde qué raíces del servidor pueden operar las herramientas MCP de archivos. Las rutas fuera de esta lista se rechazan; si no indicas ninguna, se aplican las predeterminadas del sistema operativo. Los cambios se guardan sin volver a introducir credenciales.
            </p>
          </div>
        </div>
      </div>

      {loading && servers.length === 0 && (
        <div role="status" aria-label="Cargando raíces permitidas" className="space-y-3 rounded-2xl border border-line bg-paper p-5">
          <Skeleton className="h-5 w-1/4" />
          <Skeleton className="h-3 w-1/2" />
          <Skeleton className="h-20 w-full" />
        </div>
      )}

      {error && (
        <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-[#fca5a5] bg-[#fff1f1] px-3 py-2 text-[11px] text-[#8f4637]">
          <span>{error}</span>
          <Button variant="text" onClick={async () => { await reload(); }}>Reintentar</Button>
        </div>
      )}

      {message && (
        <div role="status" className="rounded-md border border-[#2dd4bf] bg-[#f0fdfa] px-3 py-2 text-[11px] text-[#173b41]">
          {message}
        </div>
      )}

      {!loading && !error && servers.length === 0 && (
        <EmptyState title="No hay servidores en tu alcance" text="Registra o habilita un servidor para configurar sus raíces permitidas." />
      )}

      {servers.length > 0 && (
        <div className="grid grid-cols-1 gap-4">
          {servers.map((server, index) => (
            <motion.div key={`${server.id}:${server.usesDefaults ? "defaults" : server.fileRoots.join("|")}`} {...listItemMotion(index)}>
              <FileRootCard
                server={server}
                saving={savingIds.has(server.id)}
                onSave={saveRoots}
                onReset={resetRoots}
              />
            </motion.div>
          ))}
        </div>
      )}

      <div className="space-y-1 text-[10px] text-muted">
        <p>• Windows requiere rutas absolutas como <code className="font-mono">C:\Carpeta</code>; Linux usa rutas como <code className="font-mono">/srv/datos</code>.</p>
        <p>• No se permiten rutas relativas, segmentos <code className="font-mono">.</code> o <code className="font-mono">..</code>, ni la raíz de una unidad o del sistema.</p>
        <p>• Los cambios quedan registrados en auditoría y solo afectan a los servidores dentro de tu alcance.</p>
      </div>
    </div>
  );
}
