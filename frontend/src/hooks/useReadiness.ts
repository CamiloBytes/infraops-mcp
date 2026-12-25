import { useCallback, useEffect, useRef, useState } from "react";

export type ReadinessStatus = "loading" | "ready" | "unavailable" | "error";

export function useReadiness() {
  const [status, setStatus] = useState<ReadinessStatus>("loading");
  const [checkedAt, setCheckedAt] = useState<Date | null>(null);
  const [checking, setChecking] = useState(false);
  const controller = useRef<AbortController | null>(null);

  const check = useCallback(async () => {
    controller.current?.abort();
    const operation = new AbortController();
    controller.current = operation;
    setChecking(true);

    try {
      const response = await fetch("/readyz", {
        headers: { accept: "application/json" },
        cache: "no-store",
        signal: operation.signal,
      });
      if (!operation.signal.aborted) {
        setStatus(response.status === 200 ? "ready" : response.status === 503 ? "unavailable" : "error");
        setCheckedAt(new Date());
      }
    } catch {
      if (!operation.signal.aborted) {
        setStatus("error");
        setCheckedAt(new Date());
      }
    } finally {
      if (controller.current === operation) {
        controller.current = null;
        setChecking(false);
      }
    }
  }, []);

  useEffect(() => {
    check().catch(() => undefined);
    const interval = window.setInterval(() => {
      check().catch(() => undefined);
    }, 30_000);
    return () => {
      window.clearInterval(interval);
      controller.current?.abort();
      controller.current = null;
    };
  }, [check]);

  return { status, checkedAt, checking, retry: check };
}
