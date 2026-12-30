import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";
import type { LinuxAppServiceName } from "../../interfaces/server-connector.js";

const appServiceSchema = z.object({
  service: z.enum(["php-fpm", "postgresql", "mysql", "mariadb", "redis-server"], { message: "El servicio debe ser php-fpm, postgresql, mysql, mariadb o redis-server." }),
}).strict();

type AppParams = { service: LinuxAppServiceName };

export const linuxAppsOperations = [
  defineOperation({
    id: "linux.app_service.reload",
    version: 1,
    title: "Recargar servicio de aplicación Linux",
    description: "Recarga php-fpm, postgresql, mysql/mariadb o redis-server con systemctl reload mediante el helper root controlado (fallback restart), verifica que siga activo y reintenta restart en rollback. Requiere aprobación de otra persona.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_reversible", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: true,
    schema: appServiceSchema,
    summarize: (params: AppParams) => `Recargar servicio ${params.service}`,
    connectorCapability: "linux.apps",
    examples: [{ service: "php-fpm" }, { service: "postgresql" }],
    warnings: ["Recargar un servicio de aplicación puede interrumpir brevemente conexiones activas.", "Solo se permiten servicios instalados y activos de la allowlist; php-fpm valida configuración antes de recargar."],
    async readState({ connector, server, credentials, params }) {
      const inventory = await connector.getLinuxAppsInventory(server, credentials);
      const state = inventory.services.find((item) => item.service === params.service);
      return { value: state?.active === true, target: `app_service:${String(params.service)}`, snapshot: { installed: state?.installed === true, unit: state?.unit ?? null, active: state?.active === true, version: state?.version ?? null } };
    },
    requestedValue: () => true,
    validateState(state, { params }) {
      const s = state.snapshot as { installed?: boolean; active?: boolean } | undefined;
      if (s?.installed !== true) failPrecondition(`El servicio ${String(params.service)} no está instalado en el servidor`);
      if (s?.active !== true) failPrecondition(`El servicio ${String(params.service)} no está activo; inícialo con systemd antes de recargarlo`);
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      await connector.reloadLinuxAppService(server, credentials, params.service as LinuxAppServiceName, options.revert ? "restart" : "reload");
    },
    resultExtras: (state) => ({ appServiceActive: state.value === true }),
  }),
];
