import type { SelectHTMLAttributes } from "react";
import { cx } from "../ui";

export function Select({ className, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select {...rest} className={cx("rounded-lg border border-line bg-paper px-2.5 text-[13px] text-ink transition focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/20 disabled:opacity-60", className)} />;
}
