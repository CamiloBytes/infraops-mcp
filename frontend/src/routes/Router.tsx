import { Route, Routes } from "react-router-dom";
import { CloudPage, Dashboard, OperationsHistoryPage, type NavigationItem } from "../pages";
import { AccessRoute, ApprovalsRoute, AuditRoute, InventoryLayout, InventoryRoute, NotFoundRoute, OverviewRoute, ServerRoute, UsersRoute } from "./panel";
import { CertificatesRoute, FileRootsRoute, OperationWindowsRoute, PermissionsRoute, RolePermissionsRoute, SettingsRoute } from "./settings";
import { LoginRoute, RequireSession, SessionGate } from "./session";

const navigation: NavigationItem[] = [
  { name: "Resumen", icon: "◫", to: "/" },
  { name: "Servidores", icon: "▤", to: "/servidores", permission: "servers:read" },
  { name: "Trabajos", icon: "▤", to: "/trabajos", permission: "servers:read" },
  { name: "Aprobaciones", icon: "⟳", to: "/aprobaciones" },
  { name: "AWS y Azure", icon: "☁", to: "/nube", permission: "cloud:read" },
  { name: "Usuarios y roles", icon: "♙", to: "/usuarios", permission: "users:read" },
  { name: "Auditoría", icon: "≡", to: "/auditoria", permission: "audit:read" },
  { name: "Configuración", icon: "⚙", to: "/configuracion", permission: "settings:manage" },
  { name: "Acceso MCP", icon: "⌘", to: "/acceso-mcp" },
];

export function AppRouter() {
  return <Routes>
    <Route element={<SessionGate />}>
      <Route path="login" element={<LoginRoute />} />
      <Route element={<RequireSession />}>
        <Route element={<Dashboard navigation={navigation} />}>
          <Route index element={<OverviewRoute />} />
          <Route path="servidores" element={<InventoryLayout />}>
            <Route index element={<InventoryRoute />} />
            <Route path=":id" element={<ServerRoute />} />
          </Route>
          <Route path="aprobaciones" element={<ApprovalsRoute />} />
          <Route path="trabajos" element={<OperationsHistoryPage />} />
          <Route path="nube" element={<CloudPage />} />
          <Route path="usuarios" element={<UsersRoute />} />
          <Route path="auditoria" element={<AuditRoute />} />
          <Route path="configuracion" element={<SettingsRoute />}>
            <Route index element={<CertificatesRoute />} />
            <Route path="certificados" element={<CertificatesRoute />} />
            <Route path="archivos" element={<FileRootsRoute />} />
            <Route path="ventanas" element={<OperationWindowsRoute />} />
            <Route path="roles" element={<RolePermissionsRoute />} />
            <Route path="permisos" element={<PermissionsRoute />} />
          </Route>
          <Route path="acceso-mcp" element={<AccessRoute />} />
          <Route path="*" element={<NotFoundRoute />} />
        </Route>
      </Route>
    </Route>
  </Routes>;
}
