import type { HTMLAttributes } from "react";
import { cx, panel } from "../ui";

export function Panel({ className, ...rest }: HTMLAttributes<HTMLDivElement>) {
  return <div {...rest} className={cx(panel, className)} />;
}
