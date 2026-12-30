import { useCallback, useEffect, useState } from "react";
import type { RealtimeTopic } from "@infraops/contracts";
import { ApiError, request } from "../api";
import { useRealtimeInvalidation } from "./useRealtime";

export interface PanelResource<T> {
  data: T | null;
  loading: boolean;
  error: string;
  setError: (message: string) => void;
  reload: (signal?: AbortSignal, silent?: boolean) => Promise<T | null>;
}

function messageFrom(failure: unknown, fallback: string): string {
  if (failure instanceof ApiError) return failure.message;
  return failure instanceof Error ? failure.message : fallback;
}

export function usePanelResource<T>(
  url: string | null,
  onExpired: () => void,
  fallbackError: string,
  realtimeTopics: readonly RealtimeTopic[] = [],
): PanelResource<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const reload = useCallback(async (signal?: AbortSignal, silent = false): Promise<T | null> => {
    if (!url) return null;
    if (!silent) {
      setLoading(true);
      setError("");
    }
    try {
      const response = await request<T>(url, { signal });
      if (!signal?.aborted) {
        setData(response);
        if (silent) setError("");
      }
      return response;
    } catch (failure) {
      if (signal?.aborted) return null;
      if (failure instanceof ApiError && failure.code === "UNAUTHENTICATED") onExpired();
      else setError(messageFrom(failure, fallbackError));
      return null;
    } finally {
      if (!signal?.aborted && !silent) setLoading(false);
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

  useRealtimeInvalidation(realtimeTopics, () => {
    reload(undefined, true).catch(() => undefined);
  }, url !== null);

  return { data, loading, error, setError, reload };
}
