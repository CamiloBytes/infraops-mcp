import * as oidc from "openid-client";
import bcrypt from "bcryptjs";
import { createHash, randomBytes } from "node:crypto";
import { z } from "zod";
import type { InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import { config } from "../config.js";
import type { Role, User } from "../types/domain.js";
import { localUserCreateSchema } from "../validation/inputs.js";
import { can } from "./authorization-service.js";
import { AccessError, MissingEntityError, ValidationError } from "./infrastructure-service.js";

type LegacyAuthenticationRepository = {
  verifyLocalUser?: (email: string, password: string) => Promise<User | null>;
  findOrCreateOidcUser?: (input: { sub: string; email: string; name: string; groups: string[] }) => Promise<User>;
  verifyApiToken?: (tokenHash: string) => Promise<User | null>;
};

export class AuthenticationService {
  private oidcConfiguration?: Promise<oidc.Configuration>;

  constructor(private readonly repository: InfrastructureRepository) {}

  private get legacy(): LegacyAuthenticationRepository {
    return this.repository as unknown as LegacyAuthenticationRepository;
  }

  get ssoEnabled(): boolean {
    return Boolean(config.oidcIssuerUrl && config.oidcClientId && config.oidcClientSecret);
  }

  get localEnabled(): boolean {
    return config.localAuthEnabled && (["development", "test"].includes(config.env) || config.installed);
  }

  async localLogin(email: string, password: string): Promise<User | null> {
    if (!this.localEnabled) return null;
    if (typeof this.repository.getLocalUserCredentials === "function") {
      const record = await this.repository.getLocalUserCredentials(email);
      if (!record?.passwordHash || !(await bcrypt.compare(password, record.passwordHash))) return null;
      return record.user;
    }
    return this.legacy.verifyLocalUser?.(email, password) ?? null;
  }

  private oidcRole(email: string, groups: string[]): Role {
    const groupSet = new Set(groups);
    if (groupSet.has(config.oidcRootGroup) || config.bootstrapAdminEmails.includes(email)) return "root";
    if (groupSet.has(config.oidcAdminGroup)) return "admin";
    if (groupSet.has(config.oidcOperatorGroup)) return "operator";
    return "reader";
  }

  private async provisionOidcUser(input: { sub: string; email: string; name: string; groups: string[] }): Promise<User> {
    if (typeof this.repository.upsertOidcUser !== "function") {
      if (!this.legacy.findOrCreateOidcUser) throw new Error("El repositorio no permite provisionar usuarios OIDC");
      return this.legacy.findOrCreateOidcUser(input);
    }
    const email = input.email.trim().toLowerCase();
    if (!email) throw new Error("El proveedor OIDC no entregó un correo electrónico");
    const existing = await this.repository.findUserByEmail(email);
    if (existing && existing.provider !== "oidc") throw new Error("El correo del proveedor SSO ya pertenece a una cuenta local");
    return this.repository.upsertOidcUser({
      sub: input.sub,
      email,
      name: input.name || email,
      role: this.oidcRole(email, input.groups),
    });
  }

  async createApiToken(user: User, label: string) {
    const token = `io_${randomBytes(32).toString("base64url")}`;
    const hash = createHash("sha256").update(token).digest("hex");
    const metadata = await this.repository.createApiToken(user.id, hash, label.trim() || "MCP client");
    await this.repository.addAudit(user.id, "auth.api-token.created", "api-token", metadata.id, { label });
    return { ...metadata, token };
  }

  async revokeApiToken(user: User, id: string): Promise<boolean> {
    const removed = await this.repository.revokeApiToken(user.id, id);
    if (removed) await this.repository.addAudit(user.id, "auth.api-token.revoked", "api-token", id);
    return removed;
  }

  async authenticateApiToken(token: string): Promise<User | null> {
    if (!token.startsWith("io_") || token.length > 120) return null;
    const hash = createHash("sha256").update(token).digest("hex");
    if (typeof this.repository.findApiToken === "function") {
      const record = await this.repository.findApiToken(hash);
      if (!record) return null;
      if (config.env === "production" && !config.installed && record.user.provider !== "oidc") return null;
      return await this.repository.touchApiToken(record.id) ? record.user : null;
    }
    const user = await this.legacy.verifyApiToken?.(hash) ?? null;
    if (config.env === "production" && !config.installed && user?.provider !== "oidc") return null;
    return user;
  }

  async listUsers(user: User): Promise<User[]> {
    if (!can(user, "users:read")) throw new AccessError("No tienes permiso para ver usuarios");
    return this.repository.listUsers();
  }

  async createLocalUser(actor: User, input: unknown): Promise<User> {
    if (!can(actor, "users:write")) throw new AccessError("No tienes permiso para crear usuarios");
    if (!this.localEnabled) {
      throw new ValidationError("El inicio de sesión local está deshabilitado; habilita LOCAL_AUTH_ENABLED para crear usuarios locales.");
    }
    const parsed = localUserCreateSchema.safeParse(input);
    if (!parsed.success) throw new ValidationError(parsed.error.issues[0]?.message ?? "Los datos del usuario no son válidos.");
    const { email, displayName, role, password } = parsed.data;
    const scope = parsed.data.allowedServerIds ?? null;
    if (actor.role !== "root") {
      if (role === "root") throw new AccessError("Solo Root puede crear usuarios Root.");
      if (actor.allowedServerIds !== null) {
        if (scope === null) throw new AccessError("No puedes crear usuarios con alcance general.");
        if (scope.some((id) => !actor.allowedServerIds?.includes(id))) {
          throw new AccessError("El alcance solicitado excede tu alcance.");
        }
      }
    }
    const passwordHash = await bcrypt.hash(password, 12);
    const created = await this.repository.createLocalUser({
      email,
      displayName,
      role,
      passwordHash,
      allowedServerIds: scope,
    });
    if (!created) throw new ValidationError("Ya existe una cuenta con ese correo electrónico.");
    await this.repository.addAudit(actor.id, "user.local.created", "user", created.id, {
      role: created.role,
      scope: scope === null ? "all" : scope.length,
    });
    return created;
  }

  async listApiTokens(user: User) {
    return this.repository.listApiTokens(user.id);
  }

  async updateUserPolicy(actor: User, input: { id: string; role: Role; allowedServerIds?: string[] | null; permissionOverridesJson: string }): Promise<User> {
    if (!can(actor, "users:write")) throw new AccessError("No tienes permiso para cambiar roles");
    const scope = input.allowedServerIds ?? null;
    if (!z.uuid().safeParse(input.id).success || scope?.some((id) => !z.uuid().safeParse(id).success)) {
      throw new ValidationError("Identificador de usuario o servidor no válido");
    }
    let overrides: Record<string, boolean>;
    try {
      const value = JSON.parse(input.permissionOverridesJson || "{}");
      if (!value || typeof value !== "object" || Array.isArray(value) || Object.values(value).some((entry) => typeof entry !== "boolean")) throw new Error();
      overrides = value;
    } catch {
      throw new ValidationError("Las excepciones deben ser un objeto JSON de permisos booleanos");
    }
    const target = await this.repository.getUserById(input.id);
    if (!target) throw new MissingEntityError("Usuario no encontrado");
    if (actor.role !== "root") {
      if (target.role === "root" || input.role === "root" || Object.keys(overrides).length || Object.keys(target.permissionOverrides).length) {
        throw new AccessError("Solo Root puede cambiar las políticas de Root o las excepciones");
      }
      if (actor.allowedServerIds !== null && (scope === null || target.allowedServerIds === null
        || [...scope, ...target.allowedServerIds].some((id) => !actor.allowedServerIds?.includes(id)))) {
        throw new AccessError("El usuario o el alcance solicitado excede tu alcance");
      }
    }
    const user = await this.repository.updateUserPolicy(input.id, input.role, scope, overrides);
    if (!user) throw new MissingEntityError("Usuario no encontrado");
    await this.repository.addAudit(actor.id, "user.policy.updated", "user", user.id, { role: user.role });
    return user;
  }

  async recordSessionEvent(userId: string, eventType: string): Promise<void> {
    await this.repository.addAudit(userId, eventType, "user", userId);
  }

  async startSso(): Promise<{ url: URL; state: string; nonce: string; verifier: string }> {
    if (!this.ssoEnabled) throw new Error("SSO no está configurado");
    const client = await this.getOidcConfiguration();
    const verifier = oidc.randomPKCECodeVerifier();
    const challenge = await oidc.calculatePKCECodeChallenge(verifier);
    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    const url = oidc.buildAuthorizationUrl(client, {
      redirect_uri: `${config.publicUrl}/auth/oidc/callback`,
      scope: "openid email profile",
      code_challenge: challenge,
      code_challenge_method: "S256",
      state,
      nonce,
    });
    return { url, state, nonce, verifier };
  }

  async finishSso(callbackUrl: URL, expected: { state: string; nonce: string; verifier: string }): Promise<User> {
    const client = await this.getOidcConfiguration();
    const tokens = await oidc.authorizationCodeGrant(client, callbackUrl, {
      pkceCodeVerifier: expected.verifier,
      expectedState: expected.state,
      expectedNonce: expected.nonce,
    });
    const claims = tokens.claims() as unknown as Record<string, unknown> | undefined;
    if (typeof claims?.sub !== "string") throw new Error("La respuesta de inicio de sesión no contiene una identidad válida");
    const groupsClaim = claims.groups;
    const groups = Array.isArray(groupsClaim) ? groupsClaim.filter((item): item is string => typeof item === "string") : [];
    return this.provisionOidcUser({
      sub: claims.sub,
      email: typeof claims.email === "string" ? claims.email : "",
      name: typeof claims.name === "string" ? claims.name : "",
      groups,
    });
  }

  private getOidcConfiguration(): Promise<oidc.Configuration> {
    this.oidcConfiguration ??= oidc.discovery(
      new URL(config.oidcIssuerUrl), config.oidcClientId, config.oidcClientSecret,
      undefined, { execute: [oidc.enableNonRepudiationChecks] },
    ).catch((error: unknown) => {
      this.oidcConfiguration = undefined;
      throw error;
    });
    return this.oidcConfiguration;
  }
}
