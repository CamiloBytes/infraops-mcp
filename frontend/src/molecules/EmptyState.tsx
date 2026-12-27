import type { ReactNode } from "react";

export function EmptyState({ title, text, action }: { title: string; text: string; action?: ReactNode }) {
  return (
    <div className="px-6 py-12 text-center text-muted">
      <span className="mx-auto mb-3 grid size-10 place-items-center rounded-full bg-brand-soft text-lg text-brand">▤</span>
      <strong className="block font-display text-[17px] font-semibold text-ink">{title}</strong>
      <p className="my-2 text-[13px]">{text}</p>
      {action}
    </div>
  );
}
