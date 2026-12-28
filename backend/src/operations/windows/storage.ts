import { z } from "zod";
import type { WindowsVolumeCreationState, WindowsVolumeExtendState } from "../../interfaces/server-connector.js";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const windowsVolumeExtendSchema = z.object({
  driveLetter: z.string().trim().max(2, "Usa una letra de unidad válida (por ejemplo C o C:).")
    .regex(/^[A-Za-z]:?$/, "Usa una letra de unidad válida (por ejemplo C o C:)."),
  sizeGB: z.number().int("El tamaño debe ser un entero en GB.")
    .min(1, "El tamaño debe estar entre 1 y 1048576 GB.")
    .max(1_048_576, "El tamaño debe estar entre 1 y 1048576 GB."),
}).strict();

const windowsVolumeCreateSchema = z.object({
  diskNumber: z.number().int("El número de disco debe ser un entero.").min(0, "El número de disco debe estar entre 0 y 999.").max(999, "El número de disco debe estar entre 0 y 999."),
  driveLetter: z.string().trim().max(2, "Usa una letra de unidad válida (por ejemplo D o D:).").regex(/^[A-Za-z]:?$/, "Usa una letra de unidad válida (por ejemplo D o D:)."),
  sizeGB: z.number().int("El tamaño debe ser un entero en GB.").min(1, "El tamaño debe estar entre 1 y 1048576 GB.").max(1_048_576, "El tamaño debe estar entre 1 y 1048576 GB."),
  fileSystem: z.enum(["NTFS", "ReFS"], { message: "El sistema de archivos debe ser NTFS o ReFS." }).default("NTFS"),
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
  defineOperation({
    id: "windows.volume.create",
    version: 1,
    title: "Crear volumen en disco Windows",
    description: "Crea una partición nueva y la formatea con NTFS o ReFS en un disco y letra de unidad validados. La operación no es reversible automáticamente y requiere confirmar disco, letra y espacio libre antes de aprobar; requiere aprobación crítica.",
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
    schema: windowsVolumeCreateSchema,
    summarize: (params: { diskNumber: number; driveLetter: string; sizeGB: number; fileSystem: string }) => `Crear volumen ${params.driveLetter}: de ${params.sizeGB} GB (${params.fileSystem}) en disco ${params.diskNumber}`,
    connectorCapability: "windows.storage",
    normalizeParams: normalizeDriveLetter,
    warnings: ["Formatea la partición nueva; verifica el número de disco, la letra y el espacio libre antes de aprobar."],
    examples: [{ diskNumber: 1, driveLetter: "D", sizeGB: 10, fileSystem: "NTFS" }],
    async readState({ connector, server, credentials, params }) {
      const driveLetter = String(params.driveLetter);
      const diskNumber = Number(params.diskNumber);
      const state = await connector.getWindowsVolumeCreationState(server, credentials, diskNumber, driveLetter);
      return {
        value: state.volumeExists ? "present" : "absent",
        target: `volume:${driveLetter}`,
        snapshot: state,
      };
    },
    requestedValue: () => "present",
    validateState(state, { params }) {
      if (state.value !== "absent") failPrecondition("La letra de unidad ya está en uso");
      const driveLetter = String(params.driveLetter);
      if (["A", "B", "C"].includes(driveLetter)) failPrecondition("No se puede crear un volumen en la letra de unidad reservada del sistema");
      const snapshot = state.snapshot as WindowsVolumeCreationState | undefined;
      if (!snapshot?.diskExists) failPrecondition("El disco indicado no existe");
      const target = targetSizeBytes(params);
      if (snapshot.diskFreeBytes === null || snapshot.diskFreeBytes < target) {
        failPrecondition("El disco no tiene espacio libre suficiente para el volumen solicitado");
      }
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) return;
      await connector.createWindowsVolume(server, credentials, {
        diskNumber: Number(params.diskNumber),
        driveLetter: String(params.driveLetter),
        sizeBytes: targetSizeBytes(params),
        fileSystem: String(params.fileSystem) as "NTFS" | "ReFS",
      });
    },
    resultExtras(state) {
      if (state.snapshot && typeof state.snapshot === "object") {
        const snapshot = state.snapshot as Partial<WindowsVolumeCreationState>;
        return {
          ...(snapshot.volumeSizeBytes !== undefined ? { volumeSizeBytes: snapshot.volumeSizeBytes } : {}),
          ...(snapshot.fileSystem !== undefined ? { fileSystem: snapshot.fileSystem } : {}),
        };
      }
      return {};
    },
  }),
];
