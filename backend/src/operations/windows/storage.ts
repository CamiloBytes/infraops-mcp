import { z } from "zod";
import type { WindowsVolumeExtendState } from "../../interfaces/server-connector.js";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const windowsVolumeExtendSchema = z.object({
  driveLetter: z.string().trim().max(2, "Usa una letra de unidad válida (por ejemplo C o C:).")
    .regex(/^[A-Za-z]:?$/, "Usa una letra de unidad válida (por ejemplo C o C:)."),
  sizeGB: z.number().int("El tamaño debe ser un entero en GB.")
    .min(1, "El tamaño debe estar entre 1 y 1048576 GB.")
    .max(1_048_576, "El tamaño debe estar entre 1 y 1048576 GB."),
}).strict();

const GIB = 1024 ** 3;

function normalizeDriveLetter(params: Record<string, unknown>): Record<string, unknown> {
  return {
    ...params,
    driveLetter: typeof params.driveLetter === "string"
      ? params.driveLetter.trim().replace(/:$/, "").toUpperCase()
      : params.driveLetter,
  };
}

function targetSizeBytes(params: Record<string, unknown>): number {
  return Number(params.sizeGB) * GIB;
}

export const windowsStorageOperations = [
  defineOperation({
    id: "windows.volume.extend",
    version: 1,
    title: "Extender volumen de Windows",
    description: "Extiende una partición/volumen existente a un tamaño objetivo en GB con Windows Storage (Resize-Partition), validando tamaño actual y máximo soportado. La extensión no es reversible automáticamente; requiere aprobación crítica.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 60_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: windowsVolumeExtendSchema,
    summarize: (params: { driveLetter: string; sizeGB: number }) => `Extender volumen ${params.driveLetter}: a ${params.sizeGB} GB`,
    connectorCapability: "windows.storage",
    normalizeParams: normalizeDriveLetter,
    async readState({ connector, server, credentials, params }) {
      const driveLetter = String(params.driveLetter);
      const state = await connector.getWindowsVolumeExtendState(server, credentials, driveLetter);
      return {
        value: state.exists && state.sizeBytes !== null ? String(state.sizeBytes) : "absent",
        target: `volume:${driveLetter}`,
        snapshot: state,
      };
    },
    requestedValue: (params) => String(targetSizeBytes(params)),
    validateState(state, { params }) {
      const snapshot = state.snapshot as WindowsVolumeExtendState | undefined;
      if (state.value === "absent" || !snapshot?.exists || snapshot.sizeBytes === null) {
        failPrecondition("El volumen no existe");
      }
      const target = targetSizeBytes(params);
      if (target <= snapshot.sizeBytes) {
        failPrecondition("El tamaño objetivo debe ser mayor que el tamaño actual del volumen");
      }
      if (snapshot.maxSupportedBytes !== null && target > snapshot.maxSupportedBytes) {
        failPrecondition("El tamaño objetivo supera el tamaño máximo soportado por la partición");
      }
    },
    async apply({ connector, server, credentials, params }, value, options) {
      if (options.revert) return;
      await connector.extendWindowsVolume(server, credentials, String(params.driveLetter), Number(value));
    },
    resultExtras(state) {
      if (state.snapshot && typeof state.snapshot === "object" && "fileSystem" in state.snapshot) {
        return { fileSystem: (state.snapshot as { fileSystem?: unknown }).fileSystem };
      }
      return {};
    },
  }),
];
