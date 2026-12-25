import type { ReactNode } from "react";

export function PageHeading({ eyebrow, title, subtitle, action }: { eyebrow: string; title: string; subtitle: string; action?: ReactNode }) {
  return (
    <div className="mb-8 flex flex-col items-start justify-between gap-5 md:flex-row md:items-center">
      <div>
        <span className="text-[10px] font-bold uppercase tracking-[1.35px] text-brand">{eyebrow}</span>
        <h1 className="my-1.5 font-display text-[32px] font-bold leading-tight tracking-tight text-ink md:text-[43px]">{title}</h1>
        <p className="m-0 max-w-3xl text-sm leading-relaxed text-muted">{subtitle}</p>
      </div>
      {action}
    </div>
  );
}

export function SectionHeading({ title, subtitle, action }: { title: string; subtitle: string; action?: ReactNode }) {
  return (
    <div className="mb-4 flex items-center justify-between gap-4">
      <div>
        <h2 className="mb-1 font-display text-[23px] font-bold tracking-tight text-ink">{title}</h2>
        <p className="m-0 text-[13px] text-muted">{subtitle}</p>
      </div>
      {action}
    </div>
  );
}
