import { z } from "zod";
import { defineOperation } from "../controlled-operation.js";

const windowsRegistrySchema = z.object({
  setting: z.enum([
    "clear_pagefile_at_shutdown",
    "limit_blank_password_use",
    "restrict_null_session_access",
  ], { message: "Selecciona una configuración de Registro permitida." }),
  enabled: z.boolean(),
}).strict();

const windowsRegistrySettingLabels = {
  clear_pagefile_at_shutdown: "Limpiar archivo de paginación al apagar",
  limit_blank_password_use: "Limitar uso de contraseñas en blanco",
  restrict_null_session_access: "Restringir acceso de sesiones nulas",
} as const;

export const windowsRegistryOperations = [
  defineOperation({
    id: "windows.registry.set_value",
    version: 1,
    title: "Cambiar valor permitido del Registro de Windows",
    description: "Cambia un valor DWORD 0/1 de la allowlist de Registro (limpiar paginación al apagar, limitar contraseñas en blanco o restringir sesiones nulas), guardando snapshot para rollback. No admite rutas ni valores arbitrarios. Requiere aprobación crítica.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: windowsRegistrySchema,
    summarize: (params: { setting: keyof typeof windowsRegistrySettingLabels; enabled: boolean }) => `${params.enabled ? "Habilitar" : "Deshabilitar"} ${windowsRegistrySettingLabels[params.setting]}`,
    connectorCapability: "windows.registry",
    async readState({ connector, server, credentials, params }) {
      const setting = params.setting as keyof typeof windowsRegistrySettingLabels;
      const state = await connector.getWindowsRegistryValue(server, credentials, setting);
      if (state.exists && state.value === null) {
        throw new Error("El valor actual del Registro no es reversible con la allowlist");
      }
      return {
        value: state.exists ? String(state.value) : "absent",
        target: `registry:${setting}`,
        snapshot: { exists: state.exists, value: state.value },
      };
    },
    requestedValue: (params) => (params.enabled === true ? "1" : "0"),
    async apply({ connector, server, credentials, params }, value, options) {
      const setting = params.setting as keyof typeof windowsRegistrySettingLabels;
      if (options.revert) {
        const snapshot = options.snapshot as { exists?: unknown; value?: unknown } | undefined;
        if (!snapshot || typeof snapshot.exists !== "boolean" || (snapshot.exists && snapshot.value !== 0 && snapshot.value !== 1)) {
          throw new Error("No hay snapshot válido para revertir el valor del Registro");
        }
        await connector.setWindowsRegistryValue(server, credentials, setting, {
          exists: snapshot.exists,
          value: snapshot.exists ? snapshot.value as number : null,
        });
        return;
      }
      await connector.setWindowsRegistryValue(server, credentials, setting, {
        exists: true,
        value: value === "1" ? 1 : 0,
      });
    },
  }),
];
