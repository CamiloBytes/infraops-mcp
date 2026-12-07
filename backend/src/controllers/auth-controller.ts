import type { Request, Response, Router } from "express";
import { z } from "zod";
import type { InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import { AuthenticationService } from "../services/authentication-service.js";
import { requireAuthentication } from "../middleware/authentication.js";
import { rateLimit } from "../middleware/rate-limit.js";
import { config } from "../config.js";
import type { PublicUser, User } from "../types/domain.js";
import { safeReturnPath } from "@infraops/contracts";

const localLoginSchema = z.object({ email: z.string().email(), password: z.string().min(1).max(256) });

function publicUser({ permissionOverrides, ...user }: User): PublicUser {
  return { ...user, permissionOverridesJson: JSON.stringify(permissionOverrides) };
}

export function registerAuthController(router: Router, repository: InfrastructureRepository, auth: AuthenticationService): void {
  router.get("/api/auth/providers", (_request, response) => {
    response.json({ sso: auth.ssoEnabled, local: auth.localEnabled });
  });

  router.get("/auth/oidc", async (request, response, next) => {
    try {
      const login = await auth.startSso();
      request.session.oidc = { state: login.state, nonce: login.nonce, verifier: login.verifier, returnTo: safeReturnPath(request.query.returnTo) };
      request.session.save((error) => error ? next(error) : response.redirect(login.url.href));
    } catch (error) { next(error); }
  });

  router.get("/auth/oidc/callback", async (request, response) => {
    const expected = request.session.oidc;
    delete request.session.oidc;
    if (!expected) { response.redirect("/login?auth=expired"); return; }
    try {
      const url = new URL(request.originalUrl, config.publicUrl);
      const user = await auth.finishSso(url, expected);
      request.session.regenerate((error) => {
        if (error) { response.redirect("/login?auth=error"); return; }
        request.session.userId = user.id;
        void repository.addAudit(user.id, "auth.sso.login", "user", user.id).catch(() => undefined);
        request.session.save((saveError) => response.redirect(saveError ? "/login?auth=error" : safeReturnPath(expected.returnTo)));
      });
    } catch {
      response.redirect("/login?auth=error");
    }
  });

  router.post("/api/auth/local", rateLimit(10, 15 * 60 * 1000), async (request, response, next) => {
    try {
      if (!auth.localEnabled) { response.status(404).json({ error: "Inicio local deshabilitado" }); return; }
      const input = localLoginSchema.parse(request.body);
      const user = await auth.localLogin(input.email, input.password);
      if (!user) { response.status(401).json({ error: "Correo o contraseña incorrectos" }); return; }
      request.session.regenerate((error) => {
        if (error) { next(error); return; }
        request.session.userId = user.id;
        void repository.addAudit(user.id, "auth.local.login", "user", user.id).catch(() => undefined);
        request.session.save((saveError) => {
          if (saveError) next(saveError);
          else response.json({ user: publicUser(user) });
        });
      });
    } catch (error) { next(error); }
  });

  router.get("/api/auth/me", requireAuthentication(repository), (request, response) => {
    response.json({ user: request.user ? publicUser(request.user) : null });
  });

  router.post("/api/auth/logout", requireAuthentication(repository), (request: Request, response: Response, next) => {
    const user = request.user;
    request.session.destroy((error) => {
      if (error) { next(error); return; }
      response.clearCookie("infraops.sid", { secure: config.isHttps, httpOnly: true, sameSite: "lax" });
      if (user) void repository.addAudit(user.id, "auth.logout", "user", user.id).catch(() => undefined);
      response.status(204).end();
    });
  });
}
