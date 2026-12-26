import { Outlet, useOutletContext } from "react-router-dom";
import { CertificatesPage } from "../pages/CertificatesPage";
import { PermissionsPage } from "../pages/PermissionsPage";
import type { PublicUser } from "@infraops/contracts";
import { usePanelSession } from "./session";

type PanelSession = ReturnType<typeof usePanelSession>;

export function SettingsRoute() {
  const session = usePanelSession();
  const user = session.user;
  const feedback = {
    onExpired: session.expire,
    showToast: () => undefined,
    handleError: (error: unknown) => {
      if (error instanceof Error && error.message === "UNAUTHENTICATED") session.expire();
    },
  };
  return <Outlet context={{ user, feedback } satisfies { user: PublicUser; feedback: { onExpired: () => void; showToast: (text: string, error?: boolean) => void; handleError: (error: unknown) => void } }} />;
}

export function CertificatesRoute() {
  const context = useOutletContext<{ user: PublicUser; feedback: { onExpired: () => void; showToast: (text: string, error?: boolean) => void; handleError: (error: unknown) => void } }>();
  return <CertificatesPage user={context.user} feedback={context.feedback} />;
}

export function PermissionsRoute() {
  const context = useOutletContext<{ user: PublicUser; feedback: { onExpired: () => void; showToast: (text: string, error?: boolean) => void; handleError: (error: unknown) => void } }>();
  return <PermissionsPage user={context.user} feedback={context.feedback} />;
}
