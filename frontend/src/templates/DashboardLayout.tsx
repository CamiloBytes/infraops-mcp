import { useEffect, useLayoutEffect, useState, type ReactNode } from "react";
import type { PublicUser } from "@infraops/contracts";
import { NavLink, useLocation } from "react-router-dom";
import { AnimatePresence, motion, useAnimationControls, useReducedMotion } from "motion/react";
import { SlidingIndicator } from "../atoms";
import { labels } from "../format";
import { useSlidingIndicator } from "../hooks/useSlidingIndicator";
import { useRealtimeStatus } from "../hooks/useRealtime";
import { slidingTransition } from "../motion";
import type { NavigationItem } from "../pages/Dashboard";

function SidebarNav({ nav, scope, onNavigate }: { nav: NavigationItem[]; scope: string; onNavigate: () => void }) {
  const { pathname } = useLocation();
  const activeItem = nav.find((item) => item.to === "/"
    ? pathname === "/"
    : pathname === item.to || pathname.startsWith(`${item.to}/`));
  const { containerRef, setItemRef, indicator } = useSlidingIndicator(activeItem?.to ?? null, `${scope}:${nav.map((item) => item.to).join("|")}`);
  return (
    <nav ref={containerRef} className="relative grid gap-1.5" aria-label="Navegación principal">
      <SlidingIndicator
        indicator={indicator}
        className="rounded-[10px] bg-[#28505a] shadow-[inset_3px_0_#8fd9c1]"
        transition={slidingTransition}
      />
      {nav.map((item) => (
        <NavLink
          end={item.to === "/"}
          key={item.to}
          ref={setItemRef(item.to)}
          to={item.to}
          onClick={onNavigate}
          className={({ isActive }) => `relative z-10 flex min-h-[46px] items-center gap-3 rounded-[10px] px-3 text-[13px] transition ${isActive ? "text-white" : "text-[#b2c7c4] hover:bg-white/5 hover:text-white"}`}
        >
          <span className="relative z-10 w-4 text-center text-[17px] text-[#93bbb0]" aria-hidden="true">{item.icon}</span>
          <span className="relative z-10">{item.name}</span>
        </NavLink>
      ))}
    </nav>
  );
}

export function DashboardLayout({ user, nav, title, today, logout, children }: { user: PublicUser; nav: NavigationItem[]; title: string; today: string; logout: () => Promise<void>; children: ReactNode }) {
  const [menuOpen, setMenuOpen] = useState(false);
  const realtimeStatus = useRealtimeStatus();
  const realtimeLabel = realtimeStatus === "connected" ? "Tiempo real" : realtimeStatus === "reconnecting" ? "Reconectando" : realtimeStatus === "connecting" ? "Conectando" : "Sin tiempo real";
  const realtimeDot = realtimeStatus === "connected" ? "bg-[#43a88b]" : realtimeStatus === "reconnecting" || realtimeStatus === "connecting" ? "bg-[#e7a05f]" : "bg-[#bd6557]";
  const { pathname } = useLocation();
  const contentControls = useAnimationControls();
  const reduceMotion = useReducedMotion();

  useEffect(() => { setMenuOpen(false); }, [pathname]);
  useEffect(() => {
    if (!menuOpen) return;
    const onKeyDown = (event: KeyboardEvent) => { if (event.key === "Escape") setMenuOpen(false); };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [menuOpen]);
  useLayoutEffect(() => {
    const isSettings = pathname.startsWith("/configuracion");
    if (reduceMotion || isSettings) {
      contentControls.set({ opacity: 1 });
      return;
    }
    contentControls.set({ opacity: 0.82 });
    contentControls.start({ opacity: 1, transition: { duration: 0.18, ease: "easeOut" } }).catch(() => undefined);
  }, [pathname, contentControls, reduceMotion]);

  function renderSidebar(layoutScope: string) {
    return (
      <div className="flex h-full flex-col bg-deep px-[18px] pb-5 pt-8 text-[#e9f3f0]">
        <div className="flex items-center gap-2.5 px-2.5 font-display text-2xl font-bold tracking-tight text-[#f5fbf8]">
          <span className="grid size-8 place-items-center rounded-[10px] bg-mint text-lg font-bold text-deep">i</span>infraops
        </div>
        <div className="mx-2.5 mb-3 mt-14 flex items-center gap-2 text-[10px] font-bold uppercase tracking-widest text-[#9db5b4]">
          <span className="size-1.5 rounded-full bg-accent" /> Entorno de empresa
        </div>
        <SidebarNav nav={nav} scope={layoutScope} onNavigate={() => setMenuOpen(false)} />
        <div className="mt-auto">
          <div className="mb-3.5 flex items-center gap-2.5 border-t border-white/10 px-1.5 pt-4">
            <span className="size-2 rounded-full bg-[#86d7b2] shadow-[0_0_0_4px_rgba(134,215,178,0.12)]" />
            <div>
              <strong className="block text-[12px] font-semibold text-[#dfebe6]">Canal cifrado</strong>
              <small className="text-[11px] text-[#88a6a4]">TLS activo</small>
            </div>
          </div>
          <button type="button" className="flex w-full items-center gap-2.5 rounded-[11px] border border-white/15 bg-[#1c4148] p-2.5 text-left transition hover:bg-[#25434b] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-mint" onClick={logout}>
            <span className="grid size-8 shrink-0 place-items-center rounded-full bg-mint text-[12px] font-bold text-deep">{user.displayName.slice(0, 1).toUpperCase()}</span>
            <span className="min-w-0 flex-1">
              <strong className="block truncate text-[12px] font-semibold text-[#eff7f3]">{user.displayName}</strong>
              <small className="block truncate text-[11px] capitalize text-[#98b4b0]">{labels[user.role]}</small>
            </span>
            <span className="text-[15px] text-[#9cb9b4]" aria-hidden="true">→</span>
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-bg">
      <aside className="fixed inset-y-0 left-0 z-40 hidden w-[250px] md:block" aria-label="Navegación lateral">{renderSidebar("desktop")}</aside>

      <AnimatePresence>
        {menuOpen && (
          <>
            <motion.button
              type="button"
              aria-label="Cerrar navegación"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.18 }}
              className="fixed inset-0 z-30 bg-[rgba(9,29,34,0.58)] backdrop-blur-sm md:hidden"
              onClick={() => setMenuOpen(false)}
            />
            <motion.aside
              initial={{ x: -260 }}
              animate={{ x: 0 }}
              exit={{ x: -260 }}
              transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}
              className="fixed inset-y-0 left-0 z-40 w-[250px] shadow-[20px_0_50px_rgba(9,29,34,0.25)] md:hidden"
              id="mobile-navigation"
              aria-label="Navegación lateral móvil"
            >
              {renderSidebar("mobile")}
            </motion.aside>
          </>
        )}
      </AnimatePresence>

      <main className="min-h-screen md:ml-[250px]">
        <header className="sticky top-0 z-[4] flex h-[68px] items-center justify-between gap-3 border-b border-line bg-white/90 px-[clamp(16px,3.5vw,60px)] backdrop-blur-md">
          <div className="flex min-w-0 items-center gap-2.5 text-[13px]">
            <button
              type="button"
              className="grid size-9 shrink-0 place-items-center rounded-lg border border-line bg-paper text-lg text-ink shadow-sm transition hover:bg-brand-soft focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand md:hidden"
              aria-label="Abrir navegación"
              aria-expanded={menuOpen}
              aria-controls="mobile-navigation"
              onClick={() => setMenuOpen(true)}
            >
              <span aria-hidden="true">☰</span>
            </button>
            <span className="truncate text-muted">InfraOps</span><span className="text-[#c5d0cf]">/</span><strong className="truncate font-semibold text-ink">{title}</strong>
          </div>
          <div className="flex shrink-0 items-center gap-5">
            <span
              className="hidden items-center gap-1.5 text-[11px] text-muted sm:flex"
              role="status"
              title={realtimeStatus === "connected" ? "Canal de eventos en tiempo real conectado" : "Canal de eventos en tiempo real no conectado"}
            >
              <span className={`size-1.5 rounded-full ${realtimeDot} ${realtimeStatus === "connected" ? "animate-pulse" : ""}`} />
              {realtimeLabel}
            </span>
            <span className="hidden text-[11px] text-muted lg:inline">{today}</span>
          </div>
        </header>
        <motion.div animate={contentControls} initial={false} className="mx-auto max-w-[1500px] px-[clamp(16px,3.5vw,60px)] py-8 pb-24 md:py-11">
          {children}
        </motion.div>
      </main>
    </div>
  );
}
