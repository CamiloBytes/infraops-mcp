import { useEffect, useState } from "react";
import { ApiError, gql } from "../api";

type Result<T> =
  | { status: "idle" | "loading" }
  | { status: "ready"; data: T }
  | { status: "error"; error: ApiError };

export function useQuery<T>(
  query: string,
  enabled: boolean,
  revision: number,
  onExpired: () => void,
  serverId?: string,
): Result<T> {
  const [result, setResult] = useState<Result<T>>({ status: "idle" });
  useEffect(() => {
    if (!enabled) {
      setResult({ status: "idle" });
      return;
    }
    const controller = new AbortController();
    setResult((previous) => previous.status === "ready" ? previous : { status: "loading" });
    gql<T>(query, serverId ? { id: serverId } : {}, controller.signal).then((data) => {
      if (!controller.signal.aborted) setResult({ status: "ready", data });
    }).catch((error: unknown) => {
      if (controller.signal.aborted) return;
      const failure = error instanceof ApiError ? error : new ApiError("No se pudo completar la consulta.", "UNAVAILABLE");
      if (failure.code === "UNAUTHENTICATED") onExpired();
      else setResult({ status: "error", error: failure });
    });
    return () => controller.abort();
  }, [enabled, onExpired, query, revision, serverId]);
  return result;
}
