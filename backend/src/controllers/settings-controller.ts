import type { NextFunction, Request, Response, Router } from "express";
import { z } from "zod";
import type { AuthenticationService } from "../services/index.js";
import { AccessError, MissingEntityError, ValidationError } from "../services/index.js";
import { requireAuthentication, requirePermission, rateLimit } from "../middleware/index.js";
import type { InfrastructureRepository } from "../interfaces/index.js";
import { config } from "../config.js";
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

const permissionOverrideSchema = z.object({
  userId: z.string().uuid("Identificador de usuario no válido."),
  permission: z.string().min(1, "El permiso es obligatorio."),
  enabled: z.boolean(),
});

function deriveSubjectAltNames(publicUrl: string): { commonName: string; altNames: Array<{ type: 2; value: string } | { type: 7; ip: string }> } {
  const hostname = new URL(publicUrl).hostname;
  if (hostname === "localhost") {
    return { commonName: hostname, altNames: [{ type: 2, value: "localhost" }, { type: 7, ip: "127.0.0.1" }, { type: 7, ip: "::1" }] };
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    return { commonName: hostname, altNames: [{ type: 7, ip: hostname }] };
  }
  return { commonName: hostname, altNames: [{ type: 2, value: hostname }] };
}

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
      const current = loadRuntimeConfig();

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

      const overrides = { ...target.permissionOverrides, [input.permission]: input.enabled };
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
}
