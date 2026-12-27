import { useMemo } from "react";
import { NavLink, Outlet, useLocation, useOutletContext } from "react-router-dom";
import { motion } from "motion/react";
import { CertificatesPage } from "../pages/CertificatesPage";
import { FileRootsPage } from "../pages/FileRootsPage";
import { OperationWindowsPage } from "../pages/OperationWindowsPage";
import { PermissionsPage } from "../pages/PermissionsPage";
import { RolePermissionsPage } from "../pages/RolePermissionsPage";
import { ApiError } from "../api";
import { SlidingIndicator } from "../atoms";
import { can } from "../permissions";
import { useFeedback } from "../providers/FeedbackProvider";
import { useSlidingIndicator } from "../hooks/useSlidingIndicator";
import { slidingTransition } from "../motion";
import type { PublicUser } from "@infraops/contracts";
import type { SessionFeedback } from "../hooks";
import { usePanelSession } from "./session";
import { cx } from "../ui";

type SettingsContext = { user: PublicUser; feedback: SessionFeedback };

function tabClass({ isActive }: { isActive: boolean }) {
  return cx(
    "relative z-10 rounded-lg px-3 py-2 text-[12px] font-semibold transition",
    isActive ? "text-white" : "text-muted hover:bg-brand-soft hover:text-brand",
  );
}

export function SettingsRoute() {
  const session = usePanelSession();
  const { pathname } = useLocation();
  const { toast } = useFeedback();
  const user = session.user;
  const expire = session.expire;
  const feedback = useMemo<SessionFeedback>(() => ({
    onExpired: expire,
    showToast: (message, error = false) => toast(message, { tone: error ? "error" : "success" }),
    handleError: (error: unknown) => {
      if (error instanceof ApiError && error.code === "UNAUTHENTICATED") expire();
      else if (error instanceof Error) toast(error.message, { tone: "error" });
    },
  }), [expire, toast]);
  const tabs = [
    { to: "/configuracion", label: "Certificados", end: true, allowed: can(user, "settings:manage") },
    { to: "/configuracion/archivos", label: "Carpetas permitidas", end: false, allowed: can(user, "settings:manage") && can(user, "servers:write") },
    { to: "/configuracion/ventanas", label: "Ventanas de operación", end: false, allowed: can(user, "settings:manage") },
    { to: "/configuracion/roles", label: "Roles y permisos", end: false, allowed: can(user, "permissions:manage") },
    { to: "/configuracion/permisos", label: "Permisos por usuario", end: false, allowed: can(user, "permissions:manage") },
  ].filter((tab) => tab.allowed);
  const activeTab = tabs.find((tab) => (tab.end ? pathname === tab.to : pathname === tab.to || pathname.startsWith(`${tab.to}/`))) ?? null;
  const { containerRef, setItemRef, indicator } = useSlidingIndicator(activeTab?.to ?? null, tabs.map((tab) => tab.to).join("|"));
  return (
    <div className="space-y-5">
      <nav ref={containerRef} aria-label="Secciones de configuración" className="relative flex flex-wrap gap-2 rounded-xl border border-line bg-paper p-2 shadow-[0_5px_18px_rgba(17,52,53,0.03)]">
        <SlidingIndicator
          indicator={indicator}
          className="rounded-lg bg-brand shadow-[0_4px_12px_rgba(8,118,108,0.2)]"
          transition={slidingTransition}
        />
        {tabs.map((tab) => (
          <NavLink key={tab.to} ref={setItemRef(tab.to)} to={tab.to} end={tab.end} className={tabClass}>
            <span className="relative z-10">{tab.label}</span>
          </NavLink>
        ))}
      </nav>
      <motion.div
        key={pathname}
        initial={{ opacity: 0, y: 4 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}
        className="min-h-[calc(100vh-230px)]"
      >
        <Outlet context={{ user, feedback } satisfies SettingsContext} />
      </motion.div>
    </div>
  );
}

export function CertificatesRoute() {
  const context = useOutletContext<SettingsContext>();
  return <CertificatesPage user={context.user} feedback={context.feedback} />;
}

export function RolePermissionsRoute() {
  const context = useOutletContext<SettingsContext>();
  return <RolePermissionsPage user={context.user} feedback={context.feedback} />;
}

export function PermissionsRoute() {
  const context = useOutletContext<SettingsContext>();
  return <PermissionsPage user={context.user} feedback={context.feedback} />;
}

export function FileRootsRoute() {
  const context = useOutletContext<SettingsContext>();
  return <FileRootsPage user={context.user} feedback={context.feedback} />;
}

export function OperationWindowsRoute() {
  const context = useOutletContext<SettingsContext>();
  return <OperationWindowsPage user={context.user} feedback={context.feedback} />;
}
