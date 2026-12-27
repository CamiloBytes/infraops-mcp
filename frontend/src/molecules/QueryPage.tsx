import type { ReactNode } from "react";
import type { useQuery } from "../hooks/useQuery";
import { Skeleton } from "../atoms";
import { RequestError } from "./RequestError";

export function QueryPage<T>({ result, retry, children }: {
  result: ReturnType<typeof useQuery<T>>;
  retry: () => void;
  children: (data: T) => ReactNode;
}) {
  if (result.status === "error") return <RequestError error={result.error} retry={retry} />;
  if (result.status === "ready") return children(result.data);
  return (
    <div role="status" aria-label="Cargando" className="space-y-3 rounded-2xl border border-line bg-paper p-5">
      <Skeleton className="h-4 w-1/3" />
      <Skeleton className="h-3 w-2/3" />
      <div className="grid gap-2 pt-2 sm:grid-cols-2">
        <Skeleton className="h-16 w-full" />
        <Skeleton className="h-16 w-full" />
      </div>
    </div>
  );
}
