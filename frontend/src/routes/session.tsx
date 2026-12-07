import { useEffect, useState } from "react";
import { createSearchParams, Navigate, Outlet, useLocation, useOutletContext, useSearchParams } from "react-router-dom";
import { safeReturnPath, type PublicUser } from "@infraops/contracts";
import { request } from "../api";
import { useSession } from "../hooks/useSession";
import { EmptyState } from "../molecules/EmptyState";
import { Login } from "../pages/Login";
import type { LoginValues } from "../validation";

type SessionContext = ReturnType<typeof useSession>;

type PanelSession = Pick<SessionContext, "expire" | "logout" | "retry"> & { user: PublicUser };

export function usePanelSession() {
  return useOutletContext<PanelSession>();
}

export function SessionGate() {
  const context = useSession();
  const { session, retry } = context;
  if (session.status === "loading") return <p role="status">Comprobando tu sesión…</p>;
  if (session.status === "unavailable") return <EmptyState title="InfraOps no está disponible" text={session.message}
    action={<button className="button primary" onClick={retry}>Reintentar</button>} />;
  if (session.status === "forbidden") return <EmptyState title="Acceso denegado" text="Tu cuenta no puede acceder al panel."
    action={<button className="button outline" onClick={retry}>Volver a comprobar</button>} />;
  return <Outlet context={context} />;
}

export function RequireSession() {
  const { session, expire, logout, retry } = useOutletContext<SessionContext>();
  const { pathname, search, hash } = useLocation();
  if (session.status === "authenticated") {
    return <Outlet context={{ user: session.user, expire, logout, retry } satisfies PanelSession} />;
  }
  const returnTo = safeReturnPath(pathname + search + hash);
  return <Navigate replace to={{ pathname: "/login", search: createSearchParams({ returnTo }).toString() }} />;
}

export function LoginRoute() {
  const { session, login } = useOutletContext<SessionContext>();
  const [search] = useSearchParams();
  const returnTo = safeReturnPath(search.get("returnTo"));
  if (session.status === "authenticated") return <Navigate replace to={returnTo} />;
  return <LoginForm login={login} returnTo={returnTo} />;
}

type Providers = { sso: boolean; local: boolean };

function LoginForm({ login, returnTo }: { login: SessionContext["login"]; returnTo: string }) {
  const [search] = useSearchParams();
  const [providers, setProviders] = useState<Providers>();
  const [providersFailed, setProvidersFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(
    search.get("auth") === "expired" ? "La solicitud de inicio de sesión expiró. Inténtalo otra vez."
      : search.get("auth") === "error" ? "No se pudo completar el inicio de sesión corporativo." : "",
  );
  useEffect(() => {
    const controller = new AbortController();
    setProvidersFailed(false);
    request<Providers>("/api/auth/providers", { signal: controller.signal }).then((value) => {
      if (!controller.signal.aborted) setProviders(value);
    }).catch(() => {
      if (!controller.signal.aborted) setProvidersFailed(true);
    });
    return () => controller.abort();
  }, [attempt]);

  async function loginLocal(values: LoginValues) {
    if (saving) return;
    setSaving(true);
    setError("");
    try {
      await login(values.email, values.password);
    } catch (error) {
      setError(error instanceof Error ? error.message : "No se pudo iniciar sesión.");
    } finally {
      setSaving(false);
    }
  }

  if (providersFailed) return <EmptyState title="InfraOps no está disponible" text="No se pudieron consultar las opciones de inicio de sesión."
    action={<button className="button primary" onClick={() => setAttempt((value) => value + 1)}>Reintentar</button>} />;
  if (!providers) return <p role="status">Consultando opciones de inicio de sesión…</p>;
  return <Login providers={providers} error={error} onLogin={loginLocal} returnTo={returnTo} saving={saving} />;
}
