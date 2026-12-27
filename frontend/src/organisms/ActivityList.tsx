import type { ActionRequest as Action } from "@infraops/contracts";
import { Status } from "../atoms";
import { date } from "../format";

export function ActivityList({ actions }: { actions: Action[] }) {
  return (
    <div className="overflow-hidden rounded-2xl border border-line bg-paper px-4 py-0.5">
      {actions.length
        ? actions.map((item) => (
            <div className="flex min-h-16 items-center gap-3 border-b border-line py-3 text-[12px] last:border-b-0" key={item.id}>
              <span className="grid size-7 shrink-0 place-items-center rounded-full bg-brand-soft text-sm text-brand">{item.status === "succeeded" ? "✓" : "↗"}</span>
              <div className="min-w-0 flex-1 text-muted"><strong className="font-semibold text-ink">{item.action} {item.serviceName}</strong> en {item.serverName} · {item.requestedByName}</div>
              <Status status={item.status} />
              <time className="shrink-0 text-[11px] text-muted">{date(item.createdAt)}</time>
            </div>
          ))
        : <div className="flex min-h-16 items-center py-3 text-[12px] text-muted">Todavía no hay actividad registrada.</div>}
    </div>
  );
}
