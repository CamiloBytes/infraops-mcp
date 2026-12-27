import { z } from "zod";
import type { FirewallRuleSnapshot } from "../../interfaces/server-connector.js";
import { failPrecondition, type ControlledOperation } from "../controlled-operation.js";

const noWildcards = (value: string) => !/[\u0000-\u001f\u007f*?]/.test(value);
const firewallRuleNameSchema = z.string().trim().min(1, "Indica el nombre de la regla de firewall.").max(200)
  .refine(noWildcards, "El nombre de la regla no puede contener comodines ni caracteres de control.");

const firewallRuleSchema = z.object({
  ruleName: firewallRuleNameSchema,
  enabled: z.boolean(),
}).strict();
const firewallRuleDeleteSchema = z.object({
  ruleName: firewallRuleNameSchema,
}).strict();
const firewallRuleUpdateSchema = z.object({
  ruleName: firewallRuleNameSchema,
  action: z.enum(["allow", "block"], { message: "La acción debe ser allow o block." }).optional(),
  profile: z.enum(["any", "domain", "private", "public"], { message: "El perfil debe ser any, domain, private o public." }).optional(),
}).strict().refine((value) => value.action !== undefined || value.profile !== undefined, {
  message: "Indica al menos una propiedad a modificar (action o profile).",
});
const firewallRuleCreateSchema = z.object({
  ruleName: firewallRuleNameSchema,
  direction: z.enum(["inbound", "outbound"], { message: "La dirección debe ser inbound o outbound." }),
  action: z.enum(["allow", "block"], { message: "La acción debe ser allow o block." }),
  protocol: z.enum(["tcp", "udp", "icmpv4"], { message: "El protocolo debe ser tcp, udp o icmpv4." }),
  localPort: z.string().trim().regex(/^\d{1,5}$/, "El puerto local debe ser un número entre 1 y 65535.").optional(),
  profile: z.enum(["any", "domain", "private", "public"], { message: "El perfil debe ser any, domain, private o public." }),
}).strict().superRefine((input, context) => {
  if (input.localPort !== undefined) {
    const port = Number(input.localPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      context.addIssue({ code: "custom", path: ["localPort"], message: "El puerto local debe estar entre 1 y 65535." });
    }
    if (input.protocol === "icmpv4") {
      context.addIssue({ code: "custom", path: ["localPort"], message: "ICMPv4 no usa puerto local." });
    }
  }
});

function criticalFirewallPorts(serverPort: number): number[] {
  return [...new Set([serverPort, 3389, 5985, 5986])];
}

function portSpecCoversCritical(spec: string | null | undefined, criticalPorts: number[]): boolean {
  const value = (spec ?? "").trim();
  if (!value || value === "*" || value.toLowerCase() === "any") return true;
  return value.split(",").some((part) => {
    const trimmed = part.trim();
    if (/^\d+$/.test(trimmed)) return criticalPorts.includes(Number(trimmed));
    const range = trimmed.match(/^(\d+)-(\d+)$/);
    if (!range) return false;
    const start = Number(range[1]);
    const end = Number(range[2]);
    return criticalPorts.some((port) => port >= start && port <= end);
  });
}

function firewallRuleCoversCriticalInbound(snapshot: FirewallRuleSnapshot, serverPort: number): boolean {
  const direction = (snapshot.direction ?? "").toLowerCase();
  const protocol = (snapshot.protocol ?? "").toLowerCase();
  if (!direction.includes("inbound")) return false;
  if (protocol && !protocol.includes("tcp") && !protocol.includes("any")) return false;
  return portSpecCoversCritical(snapshot.localPort, criticalFirewallPorts(serverPort));
}

function isCriticalFirewallAllowRule(snapshot: FirewallRuleSnapshot, serverPort: number): boolean {
  const action = (snapshot.action ?? "").toLowerCase();
  return action === "allow" && firewallRuleCoversCriticalInbound(snapshot, serverPort);
}

function assertSafeFirewallOperation(
  operationId: ControlledOperation["id"],
  params: Record<string, unknown>,
  state: { snapshot?: unknown },
  serverPort: number,
): void {
  if (operationId === "windows.firewall.rule.create") {
    const direction = String(params.direction);
    const action = String(params.action);
    const protocol = String(params.protocol);
    if (direction === "inbound" && action === "block" && (protocol === "tcp" || protocol === "udp")) {
      const localPort = params.localPort === undefined ? undefined : String(params.localPort);
      if (!localPort) failPrecondition("Una regla de bloqueo entrante debe indicar un puerto local concreto");
      if (portSpecCoversCritical(localPort, criticalFirewallPorts(serverPort))) {
        failPrecondition("No se puede crear una regla de bloqueo entrante que cubra un puerto de acceso crítico (WinRM/RDP)");
      }
    }
    return;
  }
  if (operationId === "windows.firewall.rule.update") {
    const snapshot = state.snapshot as FirewallRuleSnapshot | undefined;
    if (snapshot && params.action === "block" && firewallRuleCoversCriticalInbound(snapshot, serverPort)) {
      failPrecondition("No se puede cambiar a bloqueo una regla que cubre un puerto de acceso crítico (WinRM/RDP)");
    }
    return;
  }
  if (operationId === "windows.firewall.rule.set_enabled" && params.enabled === false) {
    const snapshot = state.snapshot as FirewallRuleSnapshot | undefined;
    if (snapshot && isCriticalFirewallAllowRule(snapshot, serverPort)) {
      failPrecondition("No se puede deshabilitar una regla que permite un puerto de acceso crítico (WinRM/RDP)");
    }
    return;
  }
  if (operationId === "windows.firewall.rule.delete") {
    const snapshot = state.snapshot as FirewallRuleSnapshot | undefined;
    if (snapshot && isCriticalFirewallAllowRule(snapshot, serverPort)) {
      failPrecondition("No se puede eliminar una regla que permite un puerto de acceso crítico (WinRM/RDP)");
    }
  }
}

export const windowsFirewallOperations = [
  {
    id: "windows.firewall.rule.set_enabled",
    version: 1,
    title: "Activar o desactivar regla de firewall",
    description: "Cambia el estado habilitado de una regla de Windows Firewall existente. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    supportsRollback: true,
    schema: firewallRuleSchema,
    summarize: (params: { ruleName: string; enabled: boolean }) => `${params.enabled ? "Activar" : "Desactivar"} regla de firewall "${params.ruleName}"`,
    connectorMethods: ["getFirewallRuleState", "setFirewallRuleEnabled", "getFirewallRuleSnapshot"],
    async readState({ connector, server, credentials, params }) {
      const ruleName = String(params.ruleName);
      const state = await connector.getFirewallRuleState!(server, credentials, ruleName);
      const snapshot = await connector.getFirewallRuleSnapshot!(server, credentials, ruleName);
      return { value: state.enabled, target: `firewall:${ruleName}`, snapshot };
    },
    requestedValue: (params) => Boolean(params.enabled),
    validateState(state, { params, server }) {
      assertSafeFirewallOperation("windows.firewall.rule.set_enabled", params, state, server.port);
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setFirewallRuleEnabled!(server, credentials, String(params.ruleName), value === true);
    },
  },
  {
    id: "windows.firewall.rule.delete",
    version: 1,
    title: "Eliminar regla de firewall",
    description: "Elimina una regla existente de Windows Firewall guardando un snapshot previo para recrearla si falla la verificación. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: firewallRuleDeleteSchema,
    summarize: (params: { ruleName: string }) => `Eliminar regla de firewall "${params.ruleName}"`,
    connectorMethods: ["firewallRuleExists", "getFirewallRuleSnapshot", "deleteFirewallRule", "restoreFirewallRule"],
    async readState({ connector, server, credentials, params }) {
      const ruleName = String(params.ruleName);
      const state = await connector.firewallRuleExists!(server, credentials, ruleName);
      if (state.count > 1) throw new Error(`El nombre de la regla de firewall "${ruleName}" es ambiguo`);
      if (!state.exists) return { value: "absent", target: `firewall:${ruleName}` };
      const snapshot = await connector.getFirewallRuleSnapshot!(server, credentials, ruleName);
      return { value: "present", target: `firewall:${ruleName}`, snapshot };
    },
    requestedValue: () => "absent",
    validateState(state, { params, server }) {
      if (state.value !== "present") failPrecondition("La regla de firewall no existe");
      assertSafeFirewallOperation("windows.firewall.rule.delete", params, state, server.port);
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) {
        if (!options.snapshot || typeof options.snapshot !== "object") throw new Error("No hay snapshot para revertir la regla de firewall");
        await connector.restoreFirewallRule!(server, credentials, options.snapshot as FirewallRuleSnapshot);
        return;
      }
      await connector.deleteFirewallRule!(server, credentials, String(params.ruleName));
    },
  },
  {
    id: "windows.firewall.rule.update",
    version: 1,
    title: "Modificar acción o perfil de regla de firewall",
    description: "Cambia la acción (allow/block) o el perfil de una regla existente de Windows Firewall guardando snapshot para rollback. Protege puertos críticos de administración. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    supportsRollback: true,
    schema: firewallRuleUpdateSchema,
    summarize: (params: { ruleName: string; action?: string; profile?: string }) => `Modificar regla de firewall "${params.ruleName}"${params.action ? ` a acción ${params.action}` : ""}${params.profile ? ` con perfil ${params.profile}` : ""}`,
    connectorMethods: ["firewallRuleExists", "getFirewallRuleSnapshot", "updateFirewallRule", "restoreFirewallRule"],
    async readState({ connector, server, credentials, params }) {
      const ruleName = String(params.ruleName);
      const state = await connector.firewallRuleExists!(server, credentials, ruleName);
      if (state.count > 1) throw new Error(`El nombre de la regla de firewall "${ruleName}" es ambiguo`);
      if (!state.exists) return { value: "absent", target: `firewall:${ruleName}` };
      const snapshot = await connector.getFirewallRuleSnapshot!(server, credentials, ruleName);
      const action = (snapshot.action ?? "").toLowerCase();
      const profile = (snapshot.profile ?? "").toLowerCase();
      return { value: `${action}|${profile}`, target: `firewall:${ruleName}`, snapshot };
    },
    requestedValue(params, currentValue) {
      const [currentAction, currentProfile] = String(currentValue ?? "").split("|");
      const nextAction = params.action !== undefined ? String(params.action) : currentAction;
      const nextProfile = params.profile !== undefined ? String(params.profile) : currentProfile;
      return `${nextAction}|${nextProfile}`;
    },
    validateState(state, { params, server }) {
      if (state.value === "absent") failPrecondition("La regla de firewall no existe");
      assertSafeFirewallOperation("windows.firewall.rule.update", params, state, server.port);
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const ruleName = String(params.ruleName);
      if (options.revert) {
        if (!options.snapshot || typeof options.snapshot !== "object") throw new Error("No hay snapshot para revertir la regla de firewall");
        await connector.restoreFirewallRule!(server, credentials, options.snapshot as FirewallRuleSnapshot);
        return;
      }
      await connector.updateFirewallRule!(server, credentials, ruleName, {
        ...(params.action !== undefined ? { action: params.action as "allow" | "block" } : {}),
        ...(params.profile !== undefined ? { profile: params.profile as "any" | "domain" | "private" | "public" } : {}),
      });
    },
  },
  {
    id: "windows.firewall.rule.create",
    version: 1,
    title: "Crear regla de firewall",
    description: "Crea una regla entrante o saliente de Windows Firewall con parámetros estructurados. Si falla la verificación posterior, elimina la regla creada. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: firewallRuleCreateSchema,
    summarize: (params: { ruleName: string; direction: string; action: string; protocol: string; localPort?: string; profile: string }) => `Crear regla de firewall "${params.ruleName}" (${params.direction}/${params.action} ${params.protocol}${params.localPort ? ` ${params.localPort}` : ""}, perfil ${params.profile})`,
    connectorMethods: ["firewallRuleExists", "createFirewallRule", "deleteFirewallRule"],
    async readState({ connector, server, credentials, params }) {
      const ruleName = String(params.ruleName);
      const state = await connector.firewallRuleExists!(server, credentials, ruleName);
      if (state.count > 1) throw new Error(`El nombre de la regla de firewall "${ruleName}" es ambiguo`);
      return { value: state.exists ? "present" : "absent", target: `firewall:${ruleName}` };
    },
    requestedValue: () => "present",
    validateState(state, { params, server }) {
      if (state.value !== "absent") failPrecondition("Ya existe una regla de firewall con ese nombre");
      assertSafeFirewallOperation("windows.firewall.rule.create", params, state, server.port);
    },
    async apply({ connector, server, credentials, params }, value, options) {
      const ruleName = String(params.ruleName);
      if (options.revert) {
        if (value === "present") return;
        await connector.deleteFirewallRule!(server, credentials, ruleName);
        return;
      }
      await connector.createFirewallRule!(server, credentials, {
        ruleName,
        direction: String(params.direction) as "inbound" | "outbound",
        action: String(params.action) as "allow" | "block",
        protocol: String(params.protocol) as "tcp" | "udp" | "icmpv4",
        ...(params.localPort !== undefined ? { localPort: String(params.localPort) } : {}),
        profile: String(params.profile) as "any" | "domain" | "private" | "public",
      });
    },
  },
] as const satisfies readonly ControlledOperation[];
