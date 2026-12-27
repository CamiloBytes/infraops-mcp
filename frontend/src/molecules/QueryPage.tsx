import type { ReactNode } from "react";
import { AnimatePresence, motion } from "motion/react";
import type { useQuery } from "../hooks/useQuery";
import { Skeleton } from "../atoms";
import { RequestError } from "./RequestError";

const transition = { duration: 0.2, ease: [0.22, 1, 0.36, 1] as [number, number, number, number] };

export function QueryPage<T>({ result, retry, children }: {
  result: ReturnType<typeof useQuery<T>>;
  retry: () => void;
  children: (data: T) => ReactNode;
}) {
  return (
    <AnimatePresence mode="wait" initial={false}>
      {result.status === "error" ? (
        <motion.div key="error" initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={transition}>
          <RequestError error={result.error} retry={retry} />
        </motion.div>
      ) : result.status === "ready" ? (
        <motion.div key="ready" initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={transition}>
          {children(result.data)}
        </motion.div>
      ) : (
        <motion.div key="loading" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.15 }} role="status" aria-label="Cargando" className="space-y-3 rounded-2xl border border-line bg-paper p-5">
          <Skeleton className="h-4 w-1/3" />
          <Skeleton className="h-3 w-2/3" />
          <div className="grid gap-2 pt-2 sm:grid-cols-2">
            <Skeleton className="h-16 w-full" />
            <Skeleton className="h-16 w-full" />
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
