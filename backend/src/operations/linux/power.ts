import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const linuxPowerScheduleSchema = z.object({
  action: z.enum(["restart", "shutdown"], { message: "La acción debe ser restart o shutdown." }),
  delaySeconds: z.number()
    .int("El aviso debe ser un entero.")
    .min(30, "El aviso debe estar entre 30 y 3600 segundos.")
    .max(3600, "El aviso debe estar entre 30 y 3600 segundos."),
}).strict();
const linuxPowerCancelSchema = z.object({}).strict();

export const linuxPowerOperations = [
  defineOperation({
    id: "linux.power.schedule",
    version: 1,
    title: "Programar reinicio o apagado controlado Linux",
    description: "Programa un reinicio o apagado diferido mediante un timer transitorio de systemd y un helper root controlado, con aviso configurable de 30 a 3600 segundos y cancelación en rollback. Requiere aprobación crítica.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: linuxPowerScheduleSchema,
    summarize: (params: { action: string; delaySeconds: number }) => `${params.action === "restart" ? "Programar reinicio" : "Programar apagado"} Linux en ${params.delaySeconds} s`,
    connectorCapability: "linux.power",
    examples: [{ action: "restart", delaySeconds: 300 }],
    warnings: [
      "El servidor se reiniciará o apagará cuando venza el temporizador si no se cancela antes.",
      "Tras el reinicio, confirma el retorno con servers.reboot_verification usando como since la hora de la solicitud.",
    ],
    async readState({ connector, server, credentials }) {
      const state = await connector.getLinuxPowerState(server, credentials);
      return {
        value: state.scheduled ? "scheduled" : "idle",
        target: "linux_power:schedule",
        snapshot: { scheduled: state.scheduled, action: state.action, scheduledAt: state.scheduledAt },
      };
    },
    requestedValue: () => "scheduled",
    validateState(state) {
      if (state.value === "scheduled") failPrecondition("Ya existe una acción de energía programada en el servidor");
    },
    async apply({ connector, server, credentials, params }, value, options) {
      if (options.revert || value !== "scheduled") {
        await connector.cancelLinuxPower(server, credentials);
        return;
      }
      await connector.scheduleLinuxPower(server, credentials, params.action as "restart" | "shutdown", Number(params.delaySeconds));
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { action?: string | null; scheduledAt?: string | null } | undefined;
      return {
        ...(snapshot?.action ? { powerAction: snapshot.action } : {}),
        ...(snapshot?.scheduledAt ? { scheduledFor: snapshot.scheduledAt } : {}),
      };
    },
  }),
  defineOperation({
    id: "linux.power.cancel",
    version: 1,
    title: "Cancelar reinicio o apagado programado Linux",
    description: "Cancela una acción de reinicio o apagado programada previamente mediante el timer transitorio de InfraOps. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: linuxPowerCancelSchema,
    summarize: () => "Cancelar la acción de energía programada en Linux",
    connectorCapability: "linux.power",
    examples: [{}],
    warnings: [
      "La cancelación no tiene rollback automático; si se cancela por error, vuelve a programar la acción.",
    ],
    async readState({ connector, server, credentials }) {
      const state = await connector.getLinuxPowerState(server, credentials);
      return {
        value: state.scheduled ? "scheduled" : "idle",
        target: "linux_power:schedule",
        snapshot: { scheduled: state.scheduled, action: state.action, scheduledAt: state.scheduledAt },
      };
    },
    requestedValue: () => "idle",
    validateState(state) {
      if (state.value !== "scheduled") failPrecondition("No hay ninguna acción de energía programada");
    },
    async apply({ connector, server, credentials }, _value, options) {
      if (options.revert) return;
      await connector.cancelLinuxPower(server, credentials);
    },
  }),
];
