import type { TextareaHTMLAttributes } from "react";
import { cx } from "../ui";

export function TextArea({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...rest} className={cx("min-h-28 w-full rounded-lg border border-line bg-paper px-2.5 py-2 text-[13px] font-normal leading-relaxed text-ink transition focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/20 disabled:opacity-60", className)} />;
}
