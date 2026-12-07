import type { Role } from "@infraops/contracts";
import type { ServerLocation } from "@infraops/contracts";

export const serverLocationLabels: Record<ServerLocation, string> = { on_premise: "Propio u otro proveedor", aws: "AWS EC2", azure: "Azure VM" };

export const labels: Record<Role, string> = { root: "Root", admin: "Admin", operator: "Operator", reader: "Reader" };

const dateFormat = new Intl.DateTimeFormat("es-CO", { dateStyle: "medium", timeStyle: "short" });

export function date(value?: string | null) {
  return value ? dateFormat.format(new Date(value)) : "—";
}
