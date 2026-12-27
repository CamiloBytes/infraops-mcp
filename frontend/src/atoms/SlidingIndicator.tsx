import { motion, type Transition } from "motion/react";
import type { SlidingIndicatorRect } from "../hooks/useSlidingIndicator";
import { cx } from "../ui";

export function SlidingIndicator({ indicator, className, transition }: {
  indicator: SlidingIndicatorRect;
  className?: string;
  transition: Transition;
}) {
  return (
    <motion.span
      aria-hidden="true"
      initial={false}
      animate={{
        x: indicator.left,
        y: indicator.top,
        width: indicator.width,
        height: indicator.height,
        opacity: indicator.ready ? 1 : 0,
      }}
      transition={transition}
      className={cx("pointer-events-none absolute left-0 top-0 z-0", className)}
    />
  );
}
