import { z } from "zod";
import type { Permission, User } from "@infraops/contracts";
import type { CloudService, InfrastructureService } from "../services/index.js";
import { can } from "../services/authorization-service.js";
import { AccessError, ValidationError } from "../services/errors.js";

export type CapabilityPermission = Permission | readonly Permission[] | null;
export type CapabilityInputShape = Record<string, z.ZodType>;

export interface CapabilityContext {
  user: User;
  infrastructure: InfrastructureService;
  cloud: CloudService;
  requestId?: string;
}

export interface CapabilityDefinition<Shape extends CapabilityInputShape> {
  name: string;
  description: string;
  permission: CapabilityPermission;
  inputSchema: Shape;
  errorMessage: string;
  handler: (args: z.infer<z.ZodObject<Shape>>, context: CapabilityContext) => Promise<unknown>;
}

/**
 * Interface uniforme que consumen los adaptadores (MCP, HTTP u otros). La
 * validación de entrada vive en la definición de la capability: `invoke`
 * vuelve a validarla y el adaptador MCP además la publica como JSON Schema.
 */
export interface RegisteredCapability {
  name: string;
  description: string;
  permission: CapabilityPermission;
  inputSchema: CapabilityInputShape;
  errorMessage: string;
  invoke(args: Record<string, unknown>, context: CapabilityContext): Promise<unknown>;
}

export function defineCapability<Shape extends CapabilityInputShape>(definition: CapabilityDefinition<Shape>): RegisteredCapability {
  const schema = z.object(definition.inputSchema);
  return {
    name: definition.name,
    description: definition.description,
    permission: definition.permission,
    inputSchema: definition.inputSchema,
    errorMessage: definition.errorMessage,
    async invoke(args, context) {
      const permissions = definition.permission === null
        ? []
        : Array.isArray(definition.permission) ? definition.permission : [definition.permission];
      if (!permissions.every((permission) => can(context.user, permission))) {
        throw new AccessError("No tienes permiso para esta operación");
      }
      const parsed = schema.safeParse(args);
      if (!parsed.success) {
        throw new ValidationError(parsed.error.issues[0]?.message ?? "Parámetros de capability no válidos");
      }
      return definition.handler(parsed.data as z.infer<z.ZodObject<Shape>>, context);
    },
  };
}
