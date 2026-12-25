import type { NextFunction, Request, Response } from "express";
import { config } from "../config.js";

export function securityHeaders(request: Request, response: Response, next: NextFunction) {
  if (/^\/(?:api|auth|mcp|graphql)(?:\/|$)/i.test(request.path)) {
    response.setHeader("Cache-Control", "no-store");
  }
  if (config.isHttps) response.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("Referrer-Policy", "no-referrer");
  response.setHeader("X-Frame-Options", "DENY");
  const terminalOrigin = new URL(config.publicUrl);
  terminalOrigin.protocol = terminalOrigin.protocol === "https:" ? "wss:" : "ws:";
  response.setHeader("Content-Security-Policy", `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ${terminalOrigin.origin}; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`);
  next();
}
