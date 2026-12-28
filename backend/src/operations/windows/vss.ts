import { z } from "zod";
import type { WindowsRestorePointState } from "../../interfaces/server-connector.js";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const windowsRestorePointCreateSchema = z.object({
  description: z.string().trim()
    .min(3, "La descripción debe tener al menos 3 caracteres.")
    .max(100, "La descripción no puede superar 100 caracteres.")
    .regex(/^[^\u0000-\u001f\u007f]+$/, "La descripción contiene caracteres no permitidos."),
}).strict();

export const windowsVssOperations = [
  defineOperation({
    id: "windows.restore_point.create",
    version: 1,
    title: "Crear punto de restauración de Windows",
    description: "Crea un punto de restauración del sistema con Checkpoint-Computer usando una descripción validada. No se puede eliminar automáticamente desde la operación y requiere que System Restore esté disponible en el servidor.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 120_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: windowsRestorePointCreateSchema,
    summarize: (params: { description: string }) => `Crear punto de restauración "${params.description}"`,
    connectorCapability: "windows.vss",
    warnings: ["El punto de restauración no se elimina automáticamente en caso de fallo o rollback."],
    examples: [{ description: "Antes de mantenimiento de parches" }],
    async readState({ connector, server, credentials, params }) {
      const description = String(params.description);
      const state = await connector.getWindowsRestorePointState(server, credentials, description);
      return {
        value: state.exists ? "present" : "absent",
        target: `restore_point:${description}`,
        snapshot: state,
      };
    },
    requestedValue: () => "present",
    validateState(state) {
      const snapshot = state.snapshot as WindowsRestorePointState | undefined;
      if (snapshot && !snapshot.supported) failPrecondition("System Restore no está disponible en el servidor");
      if (state.value !== "absent") failPrecondition("Ya existe un punto de restauración con esa descripción");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) return;
      await connector.createWindowsRestorePoint(server, credentials, String(params.description));
    },
    resultExtras(state) {
      if (state.snapshot && typeof state.snapshot === "object") {
        const snapshot = state.snapshot as Partial<WindowsRestorePointState>;
        return {
          ...(snapshot.sequenceNumber !== undefined ? { sequenceNumber: snapshot.sequenceNumber } : {}),
          ...(snapshot.createdAt !== undefined ? { createdAt: snapshot.createdAt } : {}),
        };
      }
      return {};
    },
  }),
];
