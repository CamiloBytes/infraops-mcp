import { cx } from "../ui";

export function Skeleton({ className }: { className?: string }) {
  return (
    <span
      aria-hidden="true"
      className={cx("block animate-pulse rounded-lg bg-line/70", className)}
    />
  );
}
