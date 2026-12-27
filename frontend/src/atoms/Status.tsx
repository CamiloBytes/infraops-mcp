const colors: Record<string, string> = {
  pending: "bg-[#fff1e7] text-[#b66339]",
  approved: "bg-[#edf2fb] text-[#586a9b]",
  queued: "bg-[#eaf1fb] text-[#3f6da8]",
  running: "bg-[#e8f0fb] text-[#2f5f9e]",
  rejected: "bg-[#fbeeed] text-[#b35148]",
  succeeded: "bg-[#eaf6ef] text-[#398168]",
  failed: "bg-[#fbeeed] text-[#b35148]",
  cancelled: "bg-line text-muted",
};

function statusLabel(status: string) {
  return ({ pending: "Pendiente", approved: "Aprobada", queued: "En cola", running: "En ejecución", rejected: "Rechazada", succeeded: "Completada", failed: "Fallida", cancelled: "Cancelada" } as Record<string, string>)[status] ?? status;
}

export function Status({ status }: { status: string }) {
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full px-2 py-1 text-[9px] capitalize ${colors[status] ?? "bg-line text-muted"}`}>
      <span className="size-1 rounded-full bg-current" aria-hidden="true" />
      {statusLabel(status)}
    </span>
  );
}
