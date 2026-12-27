import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { cx } from "../ui";

export function BackButton({ to, children = "Volver", className }: { to: string; children?: ReactNode; className?: string }) {
  return (
    <Link
      to={to}
      className={cx(
        "mb-4 inline-flex items-center gap-1.5 rounded-md px-1 py-0.5 text-[12px] font-semibold text-brand transition hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand",
        className,
      )}
    >
      <span aria-hidden="true">←</span>
      {children}
    </Link>
  );
}
