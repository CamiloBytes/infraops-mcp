import { useCallback, useMemo } from "react";
import { Outlet, useLocation, useOutletContext } from "react-router-dom";
import type { PublicUser } from "@infraops/contracts";
import { ApiError } from "../api";
import type { SessionFeedback } from "../hooks";
import { EmptyState } from "../molecules";
import { can } from "../permissions";
import { useFeedback } from "../providers/FeedbackProvider";
import { usePanelSession } from "../routes/session";
import { DashboardLayout } from "../templates";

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
  const { toast } = useFeedback();
  const today = useMemo(() => new Intl.DateTimeFormat("es-CO", { dateStyle: "full" }).format(new Date()), []);

  const showToast = useCallback((text: string, error = false) => {
    toast(text, { tone: error ? "error" : "success" });
  }, [toast]);

  const handleError = useCallback((error: unknown) => {
    if (error instanceof ApiError && error.code === "UNAUTHENTICATED") expire();
    else showToast(error instanceof Error ? error.message : "Ocurrió un error", true);
  }, [expire, showToast]);

  const feedback = useMemo<SessionFeedback>(() => ({ onExpired: expire, showToast, handleError }), [expire, handleError, showToast]);
  const logoutFromPanel = useCallback(async () => {
    try { await logout(); } catch (error) { handleError(error); }
  }, [handleError, logout]);
  const outletContext = useMemo<PanelContext>(() => ({ user, feedback, refreshSession: retry }), [feedback, retry, user]);
  const allowed = (permission?: string) => !permission || can(user, permission);

  return (
    <DashboardLayout user={user} nav={navigation.filter((item) => allowed(item.permission))} title={page?.name ?? "Página no encontrada"} today={today} logout={logoutFromPanel}>
      {allowed(page?.permission)
        ? <Outlet context={outletContext} />
        : <EmptyState title="Acceso denegado" text="Tu cuenta no tiene permiso para abrir esta página." />}
    </DashboardLayout>
  );
}
