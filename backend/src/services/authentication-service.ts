import * as oidc from "openid-client";
import { createHash, randomBytes } from "node:crypto";
import type { InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import { config } from "../config.js";
import type { User } from "../types/domain.js";

export class AuthenticationService {
  private oidcConfiguration?: Promise<oidc.Configuration>;

  constructor(private readonly repository: InfrastructureRepository) {}

  get ssoEnabled(): boolean {
    return Boolean(config.oidcIssuerUrl && config.oidcClientId && config.oidcClientSecret);
  }

  get localEnabled(): boolean {
    return ["development", "test"].includes(config.env) && config.localAuthEnabled;
  }

  async localLogin(email: string, password: string): Promise<User | null> {
    if (!this.localEnabled) return null;
    return this.repository.verifyLocalUser(email, password);
  }

  async createApiToken(user: User, label: string) {
    const token = `io_${randomBytes(32).toString("base64url")}`;
    const hash = createHash("sha256").update(token).digest("hex");
    const metadata = await this.repository.createApiToken(user.id, hash, label.trim() || "MCP client");
    return { ...metadata, token };
  }

  async authenticateApiToken(token: string): Promise<User | null> {
    if (!token.startsWith("io_") || token.length > 120) return null;
    const hash = createHash("sha256").update(token).digest("hex");
    const user = await this.repository.verifyApiToken(hash);
    if (config.env === "production" && user?.provider !== "oidc") return null;
    return user;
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
    return this.repository.findOrCreateOidcUser({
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
