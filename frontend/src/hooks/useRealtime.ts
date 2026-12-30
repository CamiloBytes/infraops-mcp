import { useEffect, useRef, useState } from "react";
import type { RealtimeConnectionStatus, RealtimeTopic } from "@infraops/contracts";
import { useRealtimeContext, type RealtimeListener } from "../providers/realtime-context";

export function useRealtimeStatus(): RealtimeConnectionStatus {
  return useRealtimeContext().status;
}

export function useRealtimeEvent(
  topics: readonly RealtimeTopic[],
  listener: RealtimeListener,
  enabled = true,
): void {
  const { subscribe } = useRealtimeContext();
  const listenerRef = useRef(listener);
  listenerRef.current = listener;
  const key = topics.join("|");
  useEffect(() => {
    if (!enabled || !key) return;
    const selected = key.split("|") as RealtimeTopic[];
    return subscribe(selected, (event) => listenerRef.current(event));
  }, [enabled, key, subscribe]);
}

/**
 * Ejecuta el callback (con debounce) cuando llega un evento de los temas
 * indicados o cuando el servidor pide resincronizar tras reconectar.
 */
export function useRealtimeInvalidation(
  topics: readonly RealtimeTopic[],
  callback: () => void,
  enabled = true,
  debounceMs = 80,
): void {
  const callbackRef = useRef(callback);
  callbackRef.current = callback;
  const { subscribe } = useRealtimeContext();
  const key = topics.join("|");
  useEffect(() => {
    if (!enabled || !key) return;
    let timer: number | undefined;
    const selected = key.split("|") as RealtimeTopic[];
    const unsubscribe = subscribe(selected, () => {
      if (debounceMs <= 0) {
        callbackRef.current();
        return;
      }
      if (timer !== undefined) window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        timer = undefined;
        callbackRef.current();
      }, debounceMs);
    });
    return () => {
      unsubscribe();
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [debounceMs, enabled, key, subscribe]);
}

export function useRealtimeRevision(topics: readonly RealtimeTopic[] = [], debounceMs = 60): number {
  const [revision, setRevision] = useState(0);
  useRealtimeInvalidation(topics, () => setRevision((value) => value + 1), true, debounceMs);
  return revision;
}
