function statusLabel(status: string) { return ({ pending: "Pendiente", approved: "Aprobada", rejected: "Rechazada", succeeded: "Completada", failed: "Fallida" } as Record<string, string>)[status] ?? status; }

export function Status({ status }: { status: string }) { return <span className={`status-pill status-${status}`}>{statusLabel(status)}</span>; }
