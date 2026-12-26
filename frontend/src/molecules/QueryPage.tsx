import type { ReactNode } from "react";
import type { useQuery } from "../hooks/useQuery";
import { RequestError } from "./RequestError";

export function QueryPage<T>({ result, retry, children }: {
  result: ReturnType<typeof useQuery<T>>;
  retry: () => void;
  children: (data: T) => ReactNode;
}) {
  if (result.status === "error") return <RequestError error={result.error} retry={retry} />;
  if (result.status === "ready") return children(result.data);
  return <p role="status" className="text-sm text-muted">Cargando…</p>;
}
