import type { User } from "./domain.js";

declare global {
  namespace Express {
    interface Request {
      user?: User;
    }
  }
}

declare module "express-session" {
  interface SessionData {
    userId?: string;
    oidc?: { state: string; nonce: string; verifier: string; returnTo: string };
  }
}

export {};
