import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Outlet, useLocation, useOutletContext } from "react-router-dom";
import { AnimatePresence, MotionConfig, motion } from "motion/react";
import type { PublicUser } from "@infraops/contracts";
import { ApiError } from "../api";
import type { SessionFeedback } from "../hooks";
import { EmptyState } from "../molecules";
import { can } from "../permissions";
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
  const [toast, setToast] = useState<{ text: string; error?: boolean } | null>(null);
  const timeout = useRef<number | undefined>(undefined);
  const [today] = useState(() => new Intl.DateTimeFormat("es-CO", { dateStyle: "full" }).format(new Date()));

  useEffect(() => () => window.clearTimeout(timeout.current), []);

  const showToast = useCallback((text: string, error = false) => {
    setToast({ text, error });
    window.clearTimeout(timeout.current);
    timeout.current = window.setTimeout(() => setToast(null), 3200);
  }, []);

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
    <MotionConfig reducedMotion="user">
      <DashboardLayout user={user} nav={navigation.filter((item) => allowed(item.permission))} title={page?.name ?? "Página no encontrada"} today={today} logout={logoutFromPanel}>
        {allowed(page?.permission)
          ? <Outlet context={outletContext} />
          : <EmptyState title="Acceso denegado" text="Tu cuenta no tiene permiso para abrir esta página." />}
      </DashboardLayout>
      <AnimatePresence>
        {toast && <motion.div initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: 14 }} transition={{ duration: 0.2 }} className={`fixed bottom-6 right-6 z-20 max-w-[min(390px,calc(100vw-30px))] rounded-md px-4 py-3 text-[11px] text-[#f2f8f3] shadow-[0_5px_25px_rgba(21,51,53,0.2)] ${toast.error ? "bg-[#8f4637]" : "bg-[#173b41]"}`} role="status">{toast.text}</motion.div>}
      </AnimatePresence>
    </MotionConfig>
  );
}
