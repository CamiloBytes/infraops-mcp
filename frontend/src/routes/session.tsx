import { useState } from "react";
import { createSearchParams, Navigate, Outlet, useLocation, useOutletContext, useSearchParams } from "react-router-dom";
import { safeReturnPath, type PublicUser } from "@infraops/contracts";
import { useAuthProviders, useSession } from "../hooks";
import { EmptyState } from "../molecules";
import { Login } from "../pages/Login";
import { RealtimeProvider } from "../providers/RealtimeProvider";
import type { LoginValues } from "../validation";
import { Button } from "../atoms";

type SessionContext = ReturnType<typeof useSession>;

type PanelSession = Pick<SessionContext, "expire" | "logout" | "retry"> & { user: PublicUser };

export function usePanelSession() {
  return useOutletContext<PanelSession>();
}

export function SessionGate() {
  const context = useSession();
  const { session, retry } = context;
  if (session.status === "loading") return <p role="status" className="p-6 text-sm text-muted">Comprobando tu sesión…</p>;
  if (session.status === "unavailable") return <EmptyState title="InfraOps no está disponible" text={session.message}
    action={<Button onClick={retry}>Reintentar</Button>} />;
  if (session.status === "forbidden") return <EmptyState title="Acceso denegado" text="Tu cuenta no puede acceder al panel."
    action={<Button variant="outline" onClick={retry}>Volver a comprobar</Button>} />;
  return <Outlet context={context} />;
}

export function RequireSession() {
  const { session, expire, logout, retry } = useOutletContext<SessionContext>();
  const { pathname, search, hash } = useLocation();
  if (session.status === "authenticated") {
    return (
      <RealtimeProvider user={session.user} onExpired={expire} onSessionRefresh={retry}>
        <Outlet context={{ user: session.user, expire, logout, retry } satisfies PanelSession} />
      </RealtimeProvider>
    );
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

function LoginForm({ login, returnTo }: { login: SessionContext["login"]; returnTo: string }) {
  const [search] = useSearchParams();
  const { providers, failed, retry } = useAuthProviders();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(
    search.get("auth") === "expired" ? "La solicitud de inicio de sesión expiró. Inténtalo otra vez."
      : search.get("auth") === "error" ? "No se pudo completar el inicio de sesión corporativo." : "",
  );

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

  if (failed) return <EmptyState title="InfraOps no está disponible" text="No se pudieron consultar las opciones de inicio de sesión."
    action={<Button onClick={retry}>Reintentar</Button>} />;
  if (!providers) return <p role="status" className="p-6 text-sm text-muted">Consultando opciones de inicio de sesión…</p>;
  return <Login providers={providers} error={error} onLogin={loginLocal} returnTo={returnTo} saving={saving} />;
}
