import type { NextFunction, Request, Response } from "express";

interface Counter { count: number; resetAt: number }

export function rateLimit(maximum: number, windowMs: number) {
  const counters = new Map<string, Counter>();
  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [key, counter] of counters) if (counter.resetAt <= now) counters.delete(key);
  }, Math.min(windowMs, 60_000));
  cleanup.unref();

  return (request: Request, response: Response, next: NextFunction) => {
    const now = Date.now();
    const key = request.ip || request.socket.remoteAddress || "unknown";
    const counter = counters.get(key);
    if (!counter || counter.resetAt <= now) {
      counters.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }
    counter.count += 1;
    if (counter.count > maximum) {
      response.setHeader("Retry-After", String(Math.ceil((counter.resetAt - now) / 1000)));
      response.status(429).json({ error: "Demasiadas solicitudes. Inténtalo de nuevo más tarde." });
      return;
    }
    next();
  };
}
