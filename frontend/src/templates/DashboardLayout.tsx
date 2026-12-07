import type { ReactNode } from "react";
import type { PublicUser } from "@infraops/contracts";
import { NavLink } from "react-router-dom";
import { labels } from "../format";
import type { NavigationItem } from "../pages/Dashboard";

export function DashboardLayout({ user, nav, title, today, logout, children }: { user: PublicUser; nav: NavigationItem[]; title: string; today: string; logout: () => Promise<void>; children: ReactNode }) {
  return <div className="app-shell">
    <aside className="sidebar"><div className="brand"><span className="brand-mark">i</span><span>infraops</span></div><div className="tenant-label"><span className="tenant-dot" /> ENTORNO DE EMPRESA</div>
      <nav className="main-nav" aria-label="Navegación principal">{nav.map((item) => <NavLink end={item.to === "/"} key={item.to} to={item.to} className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}><span className="nav-icon" aria-hidden="true">{item.icon}</span>{item.name}</NavLink>)}</nav>
      <div className="sidebar-bottom"><div className="connection-status"><span className="status-pulse" /><div><strong>Canal cifrado</strong><small>TLS activo</small></div></div><button className="profile-button" onClick={logout}><span className="avatar">{user.displayName.slice(0, 1).toUpperCase()}</span><span className="profile-copy"><strong>{user.displayName}</strong><small>{labels[user.role]}</small></span><span className="logout-glyph">↗</span></button></div>
    </aside>
    <main className="workspace"><header className="topbar"><div><span className="crumb">InfraOps</span><span className="crumb-sep">/</span><strong>{title}</strong></div><div className="topbar-right"><span className="secure-label"><span />Conexión segura</span><span className="today-label">{today}</span></div></header>
      <div className="page-content space-y-2">{children}</div>
    </main>
  </div>;
}
