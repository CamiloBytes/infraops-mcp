import { useCallback, useEffect, useState } from "react";
import { request } from "../api";

export type AuthProviders = { sso: boolean; local: boolean };

export function useAuthProviders() {
  const [providers, setProviders] = useState<AuthProviders>();
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setFailed(false);
    setProviders(undefined);
    request<AuthProviders>("/api/auth/providers", { signal: controller.signal }).then((value) => {
      if (!controller.signal.aborted) setProviders(value);
    }).catch(() => {
      if (!controller.signal.aborted) setFailed(true);
    });
    return () => controller.abort();
  }, [attempt]);

  const retry = useCallback(() => setAttempt((value) => value + 1), []);
  return { providers, failed, retry };
}
