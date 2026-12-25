import type { ReactNode } from "react";
import type { PublicUser } from "@infraops/contracts";
import { NavLink } from "react-router-dom";
import { labels } from "../format";
import type { NavigationItem } from "../pages/Dashboard";

export function DashboardLayout({ user, nav, title, today, logout, children }: { user: PublicUser; nav: NavigationItem[]; title: string; today: string; logout: () => Promise<void>; children: ReactNode }) {
  return (
    <div className="min-h-screen bg-bg">
      <aside className="fixed inset-y-0 left-0 z-10 flex w-[250px] flex-col bg-deep px-[18px] pb-5 pt-8 text-[#e9f3f0]">
        <div className="flex items-center gap-2.5 px-2.5 font-display text-2xl font-bold tracking-tight text-[#f5fbf8]">
          <span className="grid size-8 place-items-center rounded-[10px] bg-mint text-lg font-bold text-deep">i</span>infraops
        </div>
        <div className="mx-2.5 mb-3 mt-14 flex items-center gap-2 text-[10px] font-bold uppercase tracking-widest text-[#9db5b4]">
          <span className="size-1.5 rounded-full bg-accent" /> Entorno de empresa
        </div>
        <nav className="grid gap-1.5" aria-label="Navegación principal">
          {nav.map((item) => (
            <NavLink end={item.to === "/"} key={item.to} to={item.to} className={({ isActive }) => `flex min-h-[46px] items-center gap-3 rounded-[10px] px-3 text-[13px] transition ${isActive ? "bg-[#28505a] text-white shadow-[inset_3px_0_#8fd9c1]" : "text-[#b2c7c4] hover:bg-white/5 hover:text-white"}`}>
              <span className="w-4 text-center text-[17px] text-[#93bbb0]" aria-hidden="true">{item.icon}</span>
              {item.name}
            </NavLink>
          ))}
        </nav>
        <div className="mt-auto">
          <div className="mb-3.5 flex items-center gap-2.5 border-t border-white/10 px-1.5 pt-4">
            <span className="size-2 rounded-full bg-[#86d7b2] shadow-[0_0_0_4px_rgba(134,215,178,0.12)]" />
            <div>
              <strong className="block text-[12px] font-semibold text-[#dfebe6]">Canal cifrado</strong>
              <small className="text-[11px] text-[#88a6a4]">TLS activo</small>
            </div>
          </div>
          <button type="button" className="flex w-full items-center gap-2.5 rounded-[11px] border border-white/15 bg-[#1c4148] p-2.5 text-left transition hover:bg-[#25434b]" onClick={logout}>
            <span className="grid size-8 shrink-0 place-items-center rounded-full bg-mint text-[12px] font-bold text-deep">{user.displayName.slice(0, 1).toUpperCase()}</span>
            <span className="min-w-0 flex-1">
              <strong className="block truncate text-[12px] font-semibold text-[#eff7f3]">{user.displayName}</strong>
              <small className="block truncate text-[11px] capitalize text-[#98b4b0]">{labels[user.role]}</small>
            </span>
            <span className="text-[15px] text-[#9cb9b4]" aria-hidden="true">↗</span>
          </button>
        </div>
      </aside>
      <main className="ml-[250px] min-h-screen">
        <header className="sticky top-0 z-[4] flex h-[68px] items-center justify-between border-b border-line bg-white/90 px-[clamp(24px,3.5vw,60px)] backdrop-blur-md">
          <div className="flex items-center gap-2.5 text-[13px]">
            <span className="text-muted">InfraOps</span><span className="text-[#c5d0cf]">/</span><strong className="font-semibold text-ink">{title}</strong>
          </div>
          <div className="flex items-center gap-5">
            <span className="flex items-center gap-1.5 text-[11px] text-muted"><span className="size-1.5 rounded-full bg-[#43a88b]" />Conexión segura</span>
            <span className="text-[11px] text-muted">{today}</span>
          </div>
        </header>
        <div className="mx-auto max-w-[1500px] px-[clamp(24px,3.5vw,60px)] py-11 pb-24">{children}</div>
      </main>
    </div>
  );
}
