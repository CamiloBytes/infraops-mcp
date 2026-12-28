import { randomUUID } from "node:crypto";
import { z } from "zod";
import { decryptSecret } from "../crypto.js";
import {
  type CapabilityConnector,
  type ConnectorCapability,
  type ConnectorRegistry,
  connectorSupports,
} from "../interfaces/server-connector.js";
import type { InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import type { ServerCredentials, ServerRecord, User } from "../types/domain.js";
import { can, canAccessServer } from "./authorization-service.js";
import { AccessError, ConnectorError, MissingEntityError, ValidationError } from "./errors.js";

export type ConnectorAuditScope = "admin" | "diagnostic" | "files" | "inventory";
export type ConnectorInvocationDetails = Record<string, string | number | boolean | null>;

export interface ConnectorInvocationAuditContext {
  user: User;
  server: ServerRecord;
  correlationId: string | undefined;
}

export interface ConnectorInvocationOptions<C extends ConnectorCapability> {
  permission: string;
  capability: C;
  auditScope: ConnectorAuditScope;
  failureMessage: string;
  logLabel?: string;
  capabilityMessage?: string;
  trackCorrelationId?: boolean;
  requiredRole?: { roles: readonly User["role"][]; message: string };
  requiredConnector?: { kind: ServerRecord["connector"]; message: string };
  successDetails?: (context: ConnectorInvocationAuditContext) => ConnectorInvocationDetails;
  errorDetails?: (context: { user: User; correlationId: string | undefined }) => ConnectorInvocationDetails;
}

export type ConnectorInvocationAction<C extends ConnectorCapability, T> = (
  connector: CapabilityConnector<C>,
  server: ServerRecord,
  credentials: ServerCredentials,
  details: ConnectorInvocationDetails,
) => Promise<T>;

export const connectorInvocationPresets = {
  diagnostic: {
    permission: "servers:diagnostics:read",
    capability: "diagnostics",
    auditScope: "diagnostic",
    failureMessage: "No se pudo completar la operación de diagnóstico",
    logLabel: "diagnóstico",
    capabilityMessage: "El conector no admite operaciones de diagnóstico",
    successDetails: ({ server }: ConnectorInvocationAuditContext) => ({ connector: server.connector }),
  },
  files: {
    capability: "files",
    auditScope: "files",
    failureMessage: "No se pudo completar la operación de archivos",
    logLabel: "archivos",
    capabilityMessage: "El conector no admite operaciones de archivos",
    successDetails: ({ server }: ConnectorInvocationAuditContext) => ({ connector: server.connector }),
  },
  inventory: {
    permission: "servers:inventory:read",
    capability: "inventory",
    auditScope: "inventory",
    failureMessage: "No se pudo completar la operación de inventario",
    logLabel: "inventario",
    capabilityMessage: "El conector no admite operaciones de inventario",
    successDetails: ({ server }: ConnectorInvocationAuditContext) => ({ connector: server.connector }),
  },
  admin: {
    capability: "admin",
    auditScope: "admin",
    failureMessage: "No se pudo completar la operación administrativa",
    capabilityMessage: "El conector no admite operaciones administrativas",
    trackCorrelationId: true,
    requiredConnector: { kind: "ssh", message: "La operación administrativa requiere un servidor SSH" },
    successDetails: ({ user, correlationId }: ConnectorInvocationAuditContext) => ({ role: user.role, correlationId: correlationId ?? null }),
    errorDetails: ({ user, correlationId }: { user: User; correlationId: string | undefined }) => ({ role: user.role, correlationId: correlationId ?? null }),
  },
} as const;

export function filesInvocationPolicy(permission: string): ConnectorInvocationOptions<"files"> {
  return { ...connectorInvocationPresets.files, permission };
}

export function adminInvocationPolicy(permission: string, elevated: boolean): ConnectorInvocationOptions<"admin"> {
  return {
    ...connectorInvocationPresets.admin,
    permission,
    ...(elevated
      ? { requiredRole: { roles: ["root", "admin"] as const, message: "La ejecución administrativa requiere rol Root o Admin" } }
      : {}),
  };
}

export function approvedPowerShellInvocationPolicy(): ConnectorInvocationOptions<"windows.approved_powershell"> {
  return {
    permission: "servers:diagnostics:read",
    capability: "windows.approved_powershell",
    auditScope: "diagnostic",
    failureMessage: "No se pudo ejecutar el script aprobado",
    logLabel: "script aprobado",
    capabilityMessage: "El conector no admite scripts aprobados",
    requiredConnector: { kind: "winrm", message: "Los scripts aprobados solo están disponibles en Windows" },
    successDetails: ({ server }) => ({ connector: server.connector }),
  };
}

function safeCorrelationId(value?: string): string {
  return value && /^[A-Za-z0-9._:-]{1,64}$/.test(value) ? value : randomUUID();
}

/**
 * Deep module de invocación autorizada a conectores: valida permiso, alcance,
 * capability declarada y credenciales; ejecuta la acción y aplica la política
 * común de auditoría y errores.
 */
export class ConnectorInvocation {
  constructor(
    private readonly repository: Pick<InfrastructureRepository, "getServer" | "addAudit">,
    private readonly connectors: ConnectorRegistry,
  ) {}

  async authorizeServer(user: User, serverId: string, permission: string): Promise<ServerRecord> {
    if (!can(user, permission)) throw new AccessError("No tienes permiso para esta operación");
    if (!z.uuid().safeParse(serverId).success) throw new ValidationError("Identificador de servidor no válido");
    if (!canAccessServer(user, serverId)) throw new AccessError("No tienes acceso a este servidor");
    const server = await this.repository.getServer(serverId);
    if (!server) throw new MissingEntityError("Servidor no encontrado");
    return server;
  }

  async resolve<C extends ConnectorCapability>(
    user: User,
    serverId: string,
    options: Pick<ConnectorInvocationOptions<C>, "permission" | "capability" | "capabilityMessage" | "requiredConnector">,
  ): Promise<{ server: ServerRecord; connector: CapabilityConnector<C>; credentials: ServerCredentials }> {
    const server = await this.authorizeServer(user, serverId, options.permission);
    if (options.requiredConnector && server.connector !== options.requiredConnector.kind) {
      throw new ConnectorError(options.requiredConnector.message);
    }
    const connector = this.connectors[server.connector];
    if (!connector) throw new ConnectorError(options.capabilityMessage ?? "El conector no está disponible para este servidor");
    if (!connectorSupports(connector, options.capability)) {
      throw new ConnectorError(options.capabilityMessage ?? "El conector no admite esta operación");
    }
    return {
      server,
      connector: connector as unknown as CapabilityConnector<C>,
      credentials: JSON.parse(decryptSecret(server.credentialCiphertext)) as ServerCredentials,
    };
  }

  async invoke<C extends ConnectorCapability, T>(
    user: User,
    serverId: string,
    policy: ConnectorInvocationOptions<C>,
    operation: string,
    details: ConnectorInvocationDetails,
    action: ConnectorInvocationAction<C, T>,
    requestedCorrelationId?: string,
  ): Promise<T> {
    const startedAt = Date.now();
    const correlationId = policy.trackCorrelationId ? safeCorrelationId(requestedCorrelationId) : undefined;
    let server: ServerRecord | undefined;
    try {
      if (policy.requiredRole && !policy.requiredRole.roles.includes(user.role)) {
        throw new AccessError(policy.requiredRole.message);
      }
      const resolved = await this.resolve(user, serverId, policy);
      server = resolved.server;
      const result = await action(resolved.connector, server, resolved.credentials, details);
      const successExtra = policy.successDetails
        ? policy.successDetails({ user, server, correlationId })
        : {};
      await this.repository.addAudit(user.id, `server.${policy.auditScope}.operation`, "server", server.id, {
        operation,
        outcome: "succeeded",
        durationMs: Date.now() - startedAt,
        ...successExtra,
        ...details,
      });
      return result;
    } catch (error) {
      const denied = error instanceof AccessError || error instanceof ValidationError || error instanceof MissingEntityError;
      if (policy.logLabel && !denied && !(error instanceof ConnectorError)) {
        const detail = error instanceof Error ? error.message : String(error);
        console.error(`Fallo en ${policy.logLabel} (${operation})${server ? ` (${server.connector}) con ${server.host}` : ""}: ${detail.slice(0, 500)}`);
      }
      const errorExtra = policy.errorDetails ? policy.errorDetails({ user, correlationId }) : {};
      await this.repository.addAudit(user.id, `server.${policy.auditScope}.${denied ? "denied" : "failed"}`, "server", serverId.slice(0, 128), {
        operation,
        outcome: denied ? "denied" : "failed",
        durationMs: Date.now() - startedAt,
        ...errorExtra,
        ...details,
      });
      if (denied || error instanceof ConnectorError) throw error;
      throw new ConnectorError(policy.failureMessage);
    }
  }
}
