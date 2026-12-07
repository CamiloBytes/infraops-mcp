import type { ActionRequest as Action } from "@infraops/contracts";
import { EmptyState } from "../molecules/EmptyState";
import { Status } from "../atoms/Status";
import { date } from "../format";

export function ActivityList({ actions }: { actions: Action[] }) {
  return <div className="activity-list">{actions.length ? actions.map((item) => <div className="activity-row" key={item.id}><div className="activity-mark">{item.status === "succeeded" ? "✓" : "↗"}</div><div className="activity-copy"><strong>{item.action} {item.serviceName}</strong> en {item.serverName} · {item.requestedByName}</div><Status status={item.status} /><time className="activity-date">{date(item.createdAt)}</time></div>) : <div className="activity-row"><div className="activity-copy">Todavía no hay actividad registrada.</div></div>}</div>;
}
