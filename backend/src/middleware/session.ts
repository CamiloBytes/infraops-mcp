import session from "express-session";
import { config } from "../config.js";

export function createSessionMiddleware(sessionStore: session.Store) {
  return session({
    name: "infraops.sid",
    secret: config.sessionSecret,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, secure: config.isHttps, sameSite: "lax", maxAge: 8 * 60 * 60 * 1000, path: "/" },
  });
}
