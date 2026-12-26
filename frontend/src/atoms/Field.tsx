import type { ReactNode } from "react";
import { cx } from "../ui";

export function Field({ label, hint, error, className, children }: { label: string; hint?: string; error?: string; className?: string; children: ReactNode }) {
  return (
    <label className={cx("flex flex-col gap-1.5 text-[12px] font-semibold text-ink", className)}>
      {label}
      {children}
      {hint && <small className="text-[11px] font-normal leading-relaxed text-muted">{hint}</small>}
      {error && <span className="text-[11px] text-[#a34435]" role="alert">{error}</span>}
    </label>
  );
}
