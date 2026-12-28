import type { Router } from "express";
import { z } from "zod";
import { allPermissions, criticalPermissions, defaultPermissionFor, defaultRolePermissions, roles, type Permission, type Role } from "@infraops/contracts";
import type { AuthenticationService, InfrastructureService } from "../services/index.js";
import { AccessError, MissingEntityError, ValidationError, getRolePermissionOverrides, setRolePermissionOverrides } from "../services/index.js";
import { requireAuthentication, requirePermission, rateLimit } from "../middleware/index.js";
import type { InfrastructureRepository } from "../interfaces/index.js";
import { iisWebPageCreateSchema, localUserCreateSchema, webPageCreateSchema } from "../validation/inputs.js";
import {
  loadRuntimeConfig,
  storeCertificate,
  updateRuntimeConfig,
} from "../runtime/index.js";
import { readFileSync } from "node:fs";
import { createPrivateKey, createSign, createVerify, X509Certificate } from "node:crypto";

const certificateSchema = z.object({
  cert: z.string().min(1, "El certificado es obligatorio."),
  key: z.string().min(1, "La clave privada es obligatoria."),
});

const permissionNameSchema = z.string().refine(
  (value): value is Permission => (allPermissions as readonly string[]).includes(value),
  "Permiso desconocido.",
);

const permissionOverrideSchema = z.object({
  userId: z.string().uuid("Identificador de usuario no válido."),
  permission: permissionNameSchema,
  // null = quitar la sobrescritura para volver a heredar del rol
  enabled: z.boolean().nullable(),
});

const rolePermissionSchema = z.object({
  role: z.enum(roles),
  permission: permissionNameSchema,
  enabled: z.boolean(),
});

const fileRootsSchema = z.object({
  fileRoots: z.array(z.string()).max(20, "Puedes configurar como máximo 20 raíces permitidas."),
});

const serverIdSchema = z.string().uuid("Identificador de servidor no válido.");

/**
 * Valida que la clave privada PEM corresponda al certificado PEM.
 * Firma un desafío con la clave privada y lo verifica con la clave pública del certificado.
 * Falla si no coinciden.
 */
function validateCertKeyPair(certPem: string, keyPem: string): void {
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(certPem);
  } catch {
    throw new ValidationError("El certificado no es un PEM válido.");
  }
  let privateKey: ReturnType<typeof createPrivateKey>;
  try {
    privateKey = createPrivateKey(keyPem);
  } catch {
    throw new ValidationError("La clave privada no es un PEM válido.");
  }

  const data = Buffer.from("infraops-cert-validation");
  const sign = createSign("SHA256");
  sign.update(data);
  sign.end();
  const signature = sign.sign(privateKey);

  const verify = createVerify("SHA256");
  verify.update(data);
  verify.end();
  if (!verify.verify(cert.publicKey, signature)) {
    throw new ValidationError("La clave privada no corresponde al certificado.");
  }
}

const CRITICAL_SELF_PERMISSIONS = ["settings:manage", "permissions:manage"];

export function registerSettingsController(
  router: Router,
  repository: InfrastructureRepository,
  authentication: AuthenticationService,
  infrastructure: InfrastructureService,
): void {
  const requireAuth = requireAuthentication(repository);

  // --- Certificados ---
  router.get("/api/settings/certificates", requireAuth, requirePermission("settings:manage"), async (_request, response, next) => {
    try {
      const current = loadRuntimeConfig();
      const certFile = current.tls.certFile;
      let issuer = null;
      let expiresAt = null;
      let san: string[] = [];
      if (certFile && typeof readFileSync === "function") {
        try {
          const pem = readFileSync(certFile, "utf8");
          const cert = new X509Certificate(pem);
          issuer = cert.issuer ?? null;
          expiresAt = cert.validTo ?? null;
          san = cert.subjectAltName ? String(cert.subjectAltName).split(",").map((s) => s.trim()) : [];
        } catch {
          // El archivo puede no existir o no ser un certificado válido aún.
        }
      }
      response.json({
        configured: Boolean(certFile),
        certFile,
        keyFile: current.tls.keyFile,
        issuer,
        expiresAt,
        san,
        mode: current.tls.mode,
      });
    } catch (error) {
      if (!response.headersSent) next(error as Error);
    }
  });

  router.post("/api/settings/certificates", requireAuth, requirePermission("settings:manage"), rateLimit(10, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const input = certificateSchema.parse(request.body);

      // Validar que el par cert+clave coincida antes de guardar nada.
      validateCertKeyPair(input.cert, input.key);

      const stored = storeCertificate(input.cert, input.key);

      updateRuntimeConfig((currentConfig) => ({
        ...currentConfig,
        tls: { mode: "custom", certFile: stored.certFile, keyFile: stored.keyFile },
      }));

      await repository.addAudit(request.user!.id, "settings.certificate.updated", "settings", "certificates", { mode: "custom" });
      response.json({ ok: true, certFile: stored.certFile, keyFile: stored.keyFile });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  // --- Raíces permitidas para archivos ---
  router.get("/api/settings/file-roots", requireAuth, requirePermission("servers:write"), async (request, response, next) => {
    try {
      const servers = await infrastructure.listFileRootSettings(request.user!);
      response.json({ servers });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.put("/api/settings/file-roots/:serverId", requireAuth, requirePermission("servers:write"), rateLimit(30, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const input = fileRootsSchema.parse(request.body);
      const serverId = serverIdSchema.parse(request.params.serverId);
      const server = await infrastructure.updateServerFileRoots(request.user!, serverId, input.fileRoots);
      response.json({ server });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  // --- Publicación de páginas web en rutas permitidas ---
  router.get("/api/servers/:serverId/web-roots", requireAuth, requirePermission("servers:files:read"), async (request, response, next) => {
    try {
      const serverId = serverIdSchema.parse(request.params.serverId);
      response.json({ webRoots: await infrastructure.listWebRoots(request.user!, serverId) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/servers/:serverId/web-pages", requireAuth, requirePermission("servers:write"), rateLimit(30, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const serverId = serverIdSchema.parse(request.params.serverId);
      const input = webPageCreateSchema.parse(request.body);
      response.status(201).json({ page: await infrastructure.createWebPage(request.user!, serverId, input) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.get("/api/servers/:serverId/iis-publish-targets", requireAuth, requirePermission("servers:inventory:read"), async (request, response, next) => {
    try {
      const serverId = serverIdSchema.parse(request.params.serverId);
      response.json({ iisTargets: await infrastructure.listIisPublishTargets(request.user!, serverId) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/servers/:serverId/iis-web-pages", requireAuth, requirePermission("servers:write"), rateLimit(30, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const serverId = serverIdSchema.parse(request.params.serverId);
      const input = iisWebPageCreateSchema.parse(request.body);
      response.status(201).json({ page: await infrastructure.createIisWebPage(request.user!, serverId, input) });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  // --- Usuarios locales ---
  router.post("/api/settings/users", requireAuth, requirePermission("users:write"), rateLimit(20, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const input = localUserCreateSchema.parse(request.body);
      const created = await authentication.createLocalUser(request.user!, input);
      response.status(201).json({
        user: {
          id: created.id,
          email: created.email,
          displayName: created.displayName,
          role: created.role,
          provider: created.provider,
          allowedServerIds: created.allowedServerIds,
          permissionOverridesJson: JSON.stringify(created.permissionOverrides),
        },
      });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  // --- Permisos por usuario ---
  router.get("/api/settings/permissions", requireAuth, requirePermission("permissions:manage"), async (_request, response, next) => {
    try {
      const users = await repository.listUsers();
      response.json(users.map((user) => ({
        id: user.id,
        email: user.email,
        displayName: user.displayName,
        role: user.role,
        provider: user.provider,
        allowedServerIds: user.allowedServerIds,
        permissionOverrides: user.permissionOverrides,
      })));
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/settings/permissions", requireAuth, requirePermission("permissions:manage"), rateLimit(20, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const input = permissionOverrideSchema.parse(request.body);
      const actor = request.user!;

      const target = await repository.getUserById(input.userId);
      if (!target) throw new MissingEntityError("Usuario no encontrado");

      // Solo root puede modificar a root o asignar rol root, ni tocar permissionOverrides de root.
      if (actor.role !== "root") {
        if (target.role === "root") throw new AccessError("Solo Root puede modificar los permisos de un usuario Root.");
        if (actor.allowedServerIds !== null && target.allowedServerIds === null) {
          throw new AccessError("No puedes modificar usuarios con alcance general.");
        }
      }

      // Evitar auto-bloqueo: no quitarse permisos críticos a sí mismo.
      if (input.userId === actor.id && input.enabled === false && CRITICAL_SELF_PERMISSIONS.includes(input.permission)) {
        throw new AccessError(`No puedes quitarte el permiso "${input.permission}" a ti mismo.`);
      }

      const overrides = { ...target.permissionOverrides };
      if (input.enabled === null) delete overrides[input.permission];
      else overrides[input.permission] = input.enabled;
      const updated = await repository.updateUserPolicy(input.userId, target.role, target.allowedServerIds, overrides);
      if (!updated) throw new MissingEntityError("Usuario no encontrado");

      await repository.addAudit(actor.id, "user.permission.updated", "user", input.userId, {
        permission: input.permission,
        enabled: input.enabled,
        targetRole: target.role,
      });

      response.json({ ok: true, permissionOverrides: updated.permissionOverrides });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  // --- Permisos por rol ---
  const listRoleOverrides = async (): Promise<Record<Role, Record<string, boolean>>> => {
    const stored = typeof repository.listRolePermissions === "function"
      ? await repository.listRolePermissions()
      : [];
    const storedMap = new Map<Role, Record<string, boolean>>(stored.map((entry) => [entry.role, entry.overrides]));
    return Object.fromEntries(roles.map((role) => [role, { ...(storedMap.get(role) ?? getRolePermissionOverrides(role)) }])) as Record<Role, Record<string, boolean>>;
  };

  router.get("/api/settings/roles", requireAuth, requirePermission("permissions:manage"), async (_request, response, next) => {
    try {
      const roleOverrides = await listRoleOverrides();
      response.json({
        permissions: [...allPermissions],
        defaults: Object.fromEntries(roles.map((role) => [role, [...defaultRolePermissions[role]]])),
        roles: roleOverrides,
      });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });

  router.post("/api/settings/roles", requireAuth, requirePermission("permissions:manage"), rateLimit(40, 15 * 60 * 1000), async (request, response, next) => {
    try {
      const input = rolePermissionSchema.parse(request.body);
      const actor = request.user!;
      const critical = (criticalPermissions as readonly string[]).includes(input.permission);

      if (input.role === "root" && !input.enabled && critical) {
        throw new AccessError(`No se pueden quitar permisos críticos al rol root ("${input.permission}").`);
      }
      if (actor.role === input.role && !input.enabled && critical) {
        throw new AccessError(`No puedes quitarte el permiso "${input.permission}" a tu propio rol.`);
      }

      const current = (typeof repository.getRolePermission === "function"
        ? await repository.getRolePermission(input.role)
        : null) ?? getRolePermissionOverrides(input.role);
      const nextOverrides = { ...current };
      const defaultEnabled = defaultPermissionFor(input.role, input.permission);
      if (input.enabled === defaultEnabled) delete nextOverrides[input.permission];
      else nextOverrides[input.permission] = input.enabled;

      const saved = await repository.upsertRolePermission(input.role, nextOverrides);
      setRolePermissionOverrides(input.role, saved);

      await repository.addAudit(actor.id, "role.permission.updated", "role", input.role, {
        permission: input.permission,
        enabled: input.enabled,
      });

      response.json({ ok: true, role: input.role, overrides: saved });
    } catch (error) {
      if (!response.headersSent) next(error);
    }
  });
}
