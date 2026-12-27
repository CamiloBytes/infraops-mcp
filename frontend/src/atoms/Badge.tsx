import type { HTMLAttributes } from "react";
import { cx } from "../ui";

export type BadgeTone = "brand" | "warn" | "neutral";

const tones: Record<BadgeTone, string> = {
  brand: "bg-brand-soft text-brand",
  warn: "bg-[#fff0e8] text-[#a95836]",
  neutral: "bg-line text-muted",
};

export function Badge({ tone = "brand", className, ...rest }: HTMLAttributes<HTMLSpanElement> & { tone?: BadgeTone }) {
  return <span {...rest} className={cx("inline-flex items-center gap-1.5 rounded-full px-2 py-1 text-[11px] font-semibold", tones[tone], className)} />;
}
