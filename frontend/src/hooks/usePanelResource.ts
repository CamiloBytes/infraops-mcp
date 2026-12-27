import { useCallback, useEffect, useState } from "react";
import { ApiError, request } from "../api";

export interface PanelResource<T> {
  data: T | null;
  loading: boolean;
  error: string;
  setError: (message: string) => void;
  reload: (signal?: AbortSignal) => Promise<T | null>;
}

function messageFrom(failure: unknown, fallback: string): string {
  if (failure instanceof ApiError) return failure.message;
  return failure instanceof Error ? failure.message : fallback;
}

export function usePanelResource<T>(
  url: string | null,
  onExpired: () => void,
  fallbackError: string,
): PanelResource<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const reload = useCallback(async (signal?: AbortSignal): Promise<T | null> => {
    if (!url) return null;
    setLoading(true);
    setError("");
    try {
      const response = await request<T>(url, { signal });
      if (!signal?.aborted) setData(response);
      return response;
    } catch (failure) {
      if (signal?.aborted) return null;
      if (failure instanceof ApiError && failure.code === "UNAUTHENTICATED") onExpired();
      else setError(messageFrom(failure, fallbackError));
      return null;
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, [url, onExpired, fallbackError]);

  useEffect(() => {
    if (!url) {
      setData(null);
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    reload(controller.signal).catch(() => undefined);
    return () => controller.abort();
  }, [reload, url]);

  return { data, loading, error, setError, reload };
}
