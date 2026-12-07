import type { ReactNode } from "react";

export function EmptyState({ title, text, action }: { title: string; text: string; action?: ReactNode }) {
  return <div className="empty-state"><span className="empty-icon">▤</span><strong>{title}</strong><p>{text}</p>{action}</div>;
}
