import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const retentionSchema = z.object({
  maxUse: z.enum(["50M", "100M", "200M", "500M", "1G", "2G", "5G"]).nullable(),
}).strict();

type RetentionParams = { maxUse: "50M" | "100M" | "200M" | "500M" | "1G" | "2G" | "5G" | null };

function desiredContent(maxUse: RetentionParams["maxUse"]): string | null {
  return maxUse === null ? null : `[Journal]\nSystemMaxUse=${maxUse}\n`;
}

export const linuxLogsOperations = [
  defineOperation({
    id: "linux.logs.journald.retention.set",
    version: 1,
    title: "Configurar retención de journald",
    description: "Escribe un drop-in /etc/systemd/journald.conf.d/90-infraops-retention.conf con SystemMaxUse de allowlist, reinicia systemd-journald y verifica el contenido; con maxUse null retira el override. Restaura el contenido previo si falla. Requiere aprobación de otra persona.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_reversible", requiresApproval: true, supportsDryRun: true, timeoutMs: 30_000, maxAttempts: 1, supportsRollback: true,
    schema: retentionSchema,
    summarize: (params: RetentionParams) => params.maxUse === null ? "Retirar override de retención de journald" : `Configurar SystemMaxUse=${params.maxUse} en journald`,
    connectorCapability: "linux.logs",
    examples: [{ maxUse: "200M" }, { maxUse: null }],
    warnings: ["Cambiar la retención de journald puede reducir o aumentar el espacio en disco usado por los logs.", "Solo se administra el drop-in 90-infraops-retention.conf; no modifica rsyslog."],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxJournaldRetentionState(server, credentials);
      const desired = desiredContent(params.maxUse as RetentionParams["maxUse"]);
      const current = state.present ? (state.content ?? "").trim() : "default";
      const desiredValue = desired ? desired.trim() : "default";
      const value = current === desiredValue ? (params.maxUse === null ? "default" : "configured") : "pending";
      return { value, target: "journald:retention", snapshot: { available: state.available, present: state.present, content: state.content } };
    },
    requestedValue: (params) => params.maxUse === null ? "default" : "configured",
    validateState(state, { params }) {
      const snapshot = state.snapshot as { available?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("systemd-journald no está activo en el servidor");
      if (state.value === "configured" && params.maxUse !== null) failPrecondition("La retención de journald ya coincide con el valor solicitado");
      if (state.value === "default" && params.maxUse === null) failPrecondition("El override de retención de InfraOps ya está retirado");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const snapshot = options.snapshot as { present?: boolean; content?: string | null } | undefined;
      if (options.revert) {
        await connector.setLinuxJournaldRetention(server, credentials, snapshot?.present && snapshot.content ? snapshot.content : null);
        return;
      }
      await connector.setLinuxJournaldRetention(server, credentials, desiredContent(params.maxUse as RetentionParams["maxUse"]));
    },
    resultExtras: (state) => ({ journaldRetentionState: state.value }),
  }),
];
