import { useEffect, useRef, useState } from "react";
import { Outlet, useLocation, useOutletContext } from "react-router-dom";
import type { PublicUser } from "@infraops/contracts";
import { ApiError } from "../api";
import type { SessionFeedback } from "../hooks/useRevision";
import { EmptyState } from "../molecules/EmptyState";
import { can } from "../permissions";
import { usePanelSession } from "../routes/session";
import { DashboardLayout } from "../templates/DashboardLayout";

export type PanelPage = { name: string; icon?: string; permission?: string };
export type NavigationItem = PanelPage & { to: string };

type PanelContext = {
  user: PublicUser;
  feedback: SessionFeedback;
  refreshSession: () => void;
};

export function usePanel() {
  return useOutletContext<PanelContext>();
}

export function Dashboard({ navigation }: { navigation: NavigationItem[] }) {
  const session = usePanelSession();
  return <PanelShell key={session.user.id} navigation={navigation} {...session} />;
}

function PanelShell({ navigation, user, expire, logout, retry }: ReturnType<typeof usePanelSession> & { navigation: NavigationItem[] }) {
  const { pathname } = useLocation();
  const page = navigation.find((item) => pathname === item.to || (item.to !== "/" && pathname.startsWith(`${item.to}/`)));
  const [toast, setToast] = useState<{ text: string; error?: boolean } | null>(null);
  const timeout = useRef<number | undefined>(undefined);
  const [today] = useState(() => new Intl.DateTimeFormat("es-CO", { dateStyle: "full" }).format(new Date()));

  useEffect(() => () => window.clearTimeout(timeout.current), []);

  function showToast(text: string, error = false) {
    setToast({ text, error });
    window.clearTimeout(timeout.current);
    timeout.current = window.setTimeout(() => setToast(null), 3200);
  }

  function handleError(error: unknown) {
    if (error instanceof ApiError && error.code === "UNAUTHENTICATED") expire();
    else showToast(error instanceof Error ? error.message : "Ocurrió un error", true);
  }

  const feedback = { onExpired: expire, showToast, handleError };
  const allowed = (permission?: string) => !permission || can(user, permission);
  return <DashboardLayout user={user} nav={navigation.filter((item) => allowed(item.permission))}
    title={page?.name ?? "Página no encontrada"} today={today} logout={async () => { try { await logout(); } catch (error) { handleError(error); } }}>
    {allowed(page?.permission)
      ? <Outlet context={{ user, feedback, refreshSession: retry } satisfies PanelContext} />
      : <EmptyState title="Acceso denegado" text="Tu cuenta no tiene permiso para abrir esta página." />}
    {toast && <div className={`toast visible ${toast.error ? "error" : ""}`} role="status">{toast.text}</div>}
  </DashboardLayout>;
}
