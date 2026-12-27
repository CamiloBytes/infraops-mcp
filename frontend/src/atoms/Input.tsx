import type { InputHTMLAttributes, Ref } from "react";
import { cx } from "../ui";

export function Input({ className, ref, ...rest }: InputHTMLAttributes<HTMLInputElement> & { ref?: Ref<HTMLInputElement> }) {
  return <input ref={ref} {...rest} className={cx("min-h-[44px] w-full rounded-lg border border-line bg-paper px-2.5 py-2 text-[13px] font-normal text-ink transition focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/20 disabled:opacity-60", className)} />;
}
