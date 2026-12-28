import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const windowsPowerControlSchema = z.object({
  action: z.enum(["restart", "shutdown"], { message: "La acción debe ser restart o shutdown." }),
  delaySeconds: z.number()
    .int("El aviso debe ser un número entero de segundos.")
    .min(30, "El aviso mínimo es de 30 segundos.")
    .max(3600, "El aviso máximo es de 3600 segundos.")
    .default(60),
}).strict();

export const windowsPowerOperations = [
  defineOperation({
    id: "windows.power.control",
    version: 1,
    title: "Programar reinicio o apagado controlado",
    description: "Programa un reinicio o apagado del servidor Windows mediante una tarea reservada de Task Scheduler, con aviso configurable entre 30 y 3600 segundos. No reinicia inmediatamente; la tarea puede cancelarse automáticamente si falla la verificación. Requiere aprobación crítica.",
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
    schema: windowsPowerControlSchema,
    summarize: (params: { action: string; delaySeconds?: number }) => `${params.action === "shutdown" ? "Programar apagado" : "Programar reinicio"} en ${params.delaySeconds ?? 60} s`,
    connectorCapability: "windows.power",
    warnings: ["Tras el reinicio, confirma el retorno con servers.reboot_verification usando como since la hora de la solicitud."],
    examples: [{ action: "restart", delaySeconds: 300 }],
    async readState({ connector, server, credentials }) {
      const state = await connector.getScheduledPowerAction(server, credentials);
      return {
        value: state.scheduled ? (state.action ?? "scheduled") : "idle",
        target: "power:windows",
        snapshot: state,
      };
    },
    requestedValue: (params) => String(params.action),
    validateState(state) {
      if (state.value !== "idle") failPrecondition("Ya existe una acción de energía programada en el servidor");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) {
        await connector.cancelScheduledPowerAction(server, credentials);
        return;
      }
      await connector.schedulePowerAction(server, credentials, {
        action: params.action as "restart" | "shutdown",
        delaySeconds: typeof params.delaySeconds === "number" ? params.delaySeconds : 60,
      });
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { scheduledAt?: string | null } | undefined;
      return { scheduledAt: snapshot?.scheduledAt ?? null };
    },
  }),
];
