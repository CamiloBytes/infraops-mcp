import { useCallback, useEffect, useState } from "react";
import type { PublicUser } from "@infraops/contracts";
import { ApiError, request } from "../api";

type Session =
  | { status: "loading" | "anonymous" | "forbidden" }
  | { status: "unavailable"; message: string }
  | { status: "authenticated"; user: PublicUser };

export function useSession() {
  const [session, setSession] = useState<Session>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    request<{ user: PublicUser }>("/api/auth/me", { signal: controller.signal }).then(({ user }) => {
      if (!controller.signal.aborted) setSession({ status: "authenticated", user });
    }).catch((error: unknown) => {
      if (controller.signal.aborted) return;
      if (error instanceof ApiError && error.code === "UNAUTHENTICATED") setSession({ status: "anonymous" });
      else if (error instanceof ApiError && error.code === "FORBIDDEN") setSession({ status: "forbidden" });
      else setSession({ status: "unavailable", message: "No se pudo comprobar tu sesión. Reintenta para volver a conectar." });
    });
    return () => controller.abort();
  }, [attempt]);
  const retry = useCallback(() => {
    setSession({ status: "loading" });
    setAttempt((value) => value + 1);
  }, []);
  const expire = useCallback(() => setSession({ status: "anonymous" }), []);
  const login = useCallback(async (email: FormDataEntryValue | null, password: FormDataEntryValue | null) => {
    const { user } = await request<{ user: PublicUser }>("/api/auth/local", {
      method: "POST", body: JSON.stringify({ email, password }),
    });
    setSession({ status: "authenticated", user });
  }, []);
  const logout = useCallback(async () => {
    try {
      await request("/api/auth/logout", { method: "POST" });
    } catch (error) {
      if (!(error instanceof ApiError) || error.code !== "UNAUTHENTICATED") throw error;
    }
    expire();
  }, [expire]);
  return { session, retry, expire, login, logout };
}
