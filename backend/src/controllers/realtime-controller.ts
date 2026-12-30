import { randomUUID } from "node:crypto";
import { ServerResponse, type IncomingMessage, type Server as HttpServer } from "node:http";
import type { Server as HttpsServer } from "node:https";
import type { Duplex } from "node:stream";
import type { Request, Response } from "express";
import type session from "express-session";
import { WebSocket, WebSocketServer } from "ws";
import { z } from "zod";
import { realtimeTopics, type RealtimeEvent, type RealtimeTopic } from "@infraops/contracts";
import { config } from "../config.js";
import { createSessionMiddleware } from "../middleware/index.js";
import type { InfrastructureService } from "../services/index.js";
import type { User } from "../types/domain.js";
import type { RealtimeHub } from "../realtime/hub.js";
import { allowedRealtimeTopics, isRealtimeEventVisible } from "../realtime/visibility.js";
import { attachUpgradeRouter, rejectUpgrade, type UpgradeHandler } from "./websocket-router.js";

export interface RealtimeGatewayOptions {
  heartbeatIntervalMs?: number;
  sessionCheckIntervalMs?: number;
  maxConnectionsPerUser?: number;
  maxConnectionsTotal?: number;
  maxMessageBytes?: number;
  rateLimitMessages?: number;
  rateLimitWindowMs?: number;
  maxInvalidMessages?: number;
  maxBufferedBytes?: number;
}

const topicSchema = z.enum(realtimeTopics);
const clientMessageSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("subscribe"),
    topics: z.array(topicSchema).min(1).max(realtimeTopics.length),
    serverIds: z.array(z.uuid()).min(1).max(100).optional(),
    since: z.number().int().min(0).optional(),
  }).strict(),
  z.object({
    type: z.literal("unsubscribe"),
    topics: z.array(topicSchema).min(1).max(realtimeTopics.length),
  }).strict(),
  z.object({ type: z.literal("ping"), t: z.number().finite().optional() }).strict(),
]);

interface ConnectionState {
  connectionId: string;
  user: User;
  sessionId: string;
  allowed: Set<RealtimeTopic>;
  topics: Set<RealtimeTopic>;
  serverIds: Set<string> | null;
  subscribed: boolean;
  lastSentId: number;
  replaying: boolean;
  pending: RealtimeEvent[];
  alive: boolean;
  windowStartedAt: number;
  messageCount: number;
  invalidCount: number;
  unsubscribeHub: () => void;
}

const DEFAULT_OPTIONS = {
  heartbeatIntervalMs: 25_000,
  sessionCheckIntervalMs: 30_000,
  maxConnectionsPerUser: 6,
  maxConnectionsTotal: 500,
  maxMessageBytes: 4_096,
  rateLimitMessages: 60,
  rateLimitWindowMs: 10_000,
  maxInvalidMessages: 5,
  maxBufferedBytes: 256 * 1024,
};

function positiveInteger(value: number | undefined, fallback: number, min = 1, max = Number.MAX_SAFE_INTEGER): number {
  const resolved = value ?? fallback;
  return Number.isFinite(resolved) ? Math.max(min, Math.min(max, Math.trunc(resolved))) : fallback;
}

function readStoredSession(store: session.Store, sessionId: string): Promise<{ userId?: unknown } | null> {
  return new Promise((resolve) => {
    try {
      store.get(sessionId, (error, value) => resolve(error ? null : (value as { userId?: unknown } | null | undefined) ?? null));
    } catch {
      resolve(null);
    }
  });
}

export function createRealtimeGateway(
  realtime: RealtimeHub,
  infrastructure: InfrastructureService,
  sessionStore: session.Store,
  options: RealtimeGatewayOptions = {},
): { upgrade: UpgradeHandler; close: () => void } {
  const settings = {
    heartbeatIntervalMs: positiveInteger(options.heartbeatIntervalMs, DEFAULT_OPTIONS.heartbeatIntervalMs, 20, 300_000),
    sessionCheckIntervalMs: positiveInteger(options.sessionCheckIntervalMs, DEFAULT_OPTIONS.sessionCheckIntervalMs, 20, 3_600_000),
    maxConnectionsPerUser: positiveInteger(options.maxConnectionsPerUser, DEFAULT_OPTIONS.maxConnectionsPerUser, 1, 100),
    maxConnectionsTotal: positiveInteger(options.maxConnectionsTotal, DEFAULT_OPTIONS.maxConnectionsTotal, 1, 10_000),
    maxMessageBytes: positiveInteger(options.maxMessageBytes, DEFAULT_OPTIONS.maxMessageBytes, 64, 65_536),
    rateLimitMessages: positiveInteger(options.rateLimitMessages, DEFAULT_OPTIONS.rateLimitMessages, 1, 10_000),
    rateLimitWindowMs: positiveInteger(options.rateLimitWindowMs, DEFAULT_OPTIONS.rateLimitWindowMs, 100, 3_600_000),
    maxInvalidMessages: positiveInteger(options.maxInvalidMessages, DEFAULT_OPTIONS.maxInvalidMessages, 1, 100),
    maxBufferedBytes: positiveInteger(options.maxBufferedBytes, DEFAULT_OPTIONS.maxBufferedBytes, 1_024, 16 * 1024 * 1024),
  };
  const origin = new URL(config.publicUrl).origin;
  const parser = createSessionMiddleware(sessionStore);
  const sockets = new WebSocketServer({ noServer: true, maxPayload: settings.maxMessageBytes + 1024, perMessageDeflate: false });
  const states = new Map<WebSocket, ConnectionState>();
  const activeByUser = new Map<string, number>();
  const sessionsByState = new Map<ConnectionState, WebSocket>();
  let closing = false;

  function send(websocket: WebSocket, message: Record<string, unknown>): boolean {
    if (websocket.readyState !== WebSocket.OPEN) return false;
    if (websocket.bufferedAmount > settings.maxBufferedBytes) {
      websocket.terminate();
      return false;
    }
    try {
      websocket.send(JSON.stringify(message));
      return true;
    } catch {
      websocket.terminate();
      return false;
    }
  }

  function canDeliver(state: ConnectionState, event: RealtimeEvent): boolean {
    if (!state.subscribed || !state.topics.has(event.topic)) return false;
    if (state.serverIds && event.serverId && !state.serverIds.has(event.serverId)) return false;
    return isRealtimeEventVisible(state.user, event);
  }

  function deliver(state: ConnectionState, event: RealtimeEvent): void {
    if (event.id <= state.lastSentId) return;
    const websocket = sessionsByState.get(state);
    if (!websocket || !send(websocket, { type: "event", event })) return;
    state.lastSentId = event.id;
  }

  function protocolError(websocket: WebSocket, state: ConnectionState, code: string, message: string): void {
    state.invalidCount += 1;
    send(websocket, { type: "error", code, message });
    if (state.invalidCount >= settings.maxInvalidMessages) websocket.close(1008, "Demasiados mensajes no válidos");
  }

  function cleanup(websocket: WebSocket): void {
    const state = states.get(websocket);
    if (!state) return;
    states.delete(websocket);
    sessionsByState.delete(state);
    state.unsubscribeHub();
    const remaining = (activeByUser.get(state.user.id) ?? 1) - 1;
    if (remaining > 0) activeByUser.set(state.user.id, remaining);
    else activeByUser.delete(state.user.id);
  }

  function handleClientMessage(websocket: WebSocket, raw: Buffer, isBinary: boolean): void {
    const state = states.get(websocket);
    if (!state) return;
    const now = Date.now();
    if (now - state.windowStartedAt > settings.rateLimitWindowMs) {
      state.windowStartedAt = now;
      state.messageCount = 0;
    }
    state.messageCount += 1;
    if (state.messageCount > settings.rateLimitMessages) {
      send(websocket, { type: "error", code: "RATE_LIMITED", message: "Demasiados mensajes en el canal de tiempo real." });
      websocket.close(1008, "Límite de mensajes alcanzado");
      return;
    }
    if (isBinary || raw.length > settings.maxMessageBytes) {
      protocolError(websocket, state, "INVALID_MESSAGE", "El mensaje no es válido.");
      return;
    }
    let parsed: z.infer<typeof clientMessageSchema>;
    try {
      parsed = clientMessageSchema.parse(JSON.parse(raw.toString("utf8")));
    } catch {
      protocolError(websocket, state, "INVALID_MESSAGE", "El mensaje no es válido.");
      return;
    }
    state.invalidCount = 0;
    if (parsed.type === "ping") {
      send(websocket, { type: "pong", t: parsed.t ?? null, serverTime: new Date().toISOString() });
      return;
    }
    if (parsed.type === "unsubscribe") {
      for (const topic of parsed.topics) state.topics.delete(topic);
      send(websocket, { type: "unsubscribed", topics: [...state.topics] });
      return;
    }

    const requested = [...new Set(parsed.topics)];
    const forbidden = requested.filter((topic) => !state.allowed.has(topic));
    const granted = requested.filter((topic) => state.allowed.has(topic));
    if (forbidden.length) {
      send(websocket, { type: "error", code: "FORBIDDEN_TOPIC", message: "No tienes permiso para algunos temas solicitados.", topics: forbidden });
    }
    if (!granted.length) return;
    state.topics = new Set(granted);
    state.serverIds = parsed.serverIds ? new Set(parsed.serverIds) : null;
    state.subscribed = true;
    if (parsed.since !== undefined) state.lastSentId = parsed.since;
    send(websocket, {
      type: "subscribed",
      topics: [...state.topics],
      serverIds: parsed.serverIds ?? null,
      since: parsed.since ?? null,
      latestEventId: realtime.latestEventId,
    });
    if (parsed.since === undefined) return;

    state.replaying = true;
    state.pending = [];
    try {
      const replay = realtime.replay(parsed.since, (event) => canDeliver(state, event));
      if (replay.resync) {
        state.lastSentId = Math.max(state.lastSentId, realtime.latestEventId);
        send(websocket, { type: "resync", latestEventId: realtime.latestEventId });
      } else {
        for (const event of replay.events) deliver(state, event);
      }
    } finally {
      state.replaying = false;
      const pending = state.pending.sort((left, right) => left.id - right.id);
      state.pending = [];
      for (const event of pending) {
        if (canDeliver(state, event)) deliver(state, event);
      }
    }
  }

  function register(websocket: WebSocket, user: User, sessionId: string): void {
    const connectionId = randomUUID();
    const state: ConnectionState = {
      connectionId,
      user,
      sessionId,
      allowed: new Set(allowedRealtimeTopics(user)),
      topics: new Set(),
      serverIds: null,
      subscribed: false,
      lastSentId: 0,
      replaying: false,
      pending: [],
      alive: true,
      windowStartedAt: Date.now(),
      messageCount: 0,
      invalidCount: 0,
      unsubscribeHub: () => undefined,
    };
    state.unsubscribeHub = realtime.subscribe(
      (event) => canDeliver(state, event),
      (event) => {
        if (state.replaying) state.pending.push(event);
        else deliver(state, event);
      },
    );
    states.set(websocket, state);
    sessionsByState.set(state, websocket);
    activeByUser.set(user.id, (activeByUser.get(user.id) ?? 0) + 1);
    websocket.on("pong", () => { state.alive = true; });
    websocket.on("message", (data, isBinary) => {
      const buffer = Buffer.isBuffer(data) ? data : Array.isArray(data) ? Buffer.concat(data) : Buffer.from(data as ArrayBuffer);
      handleClientMessage(websocket, buffer, isBinary);
    });
    websocket.on("close", () => cleanup(websocket));
    websocket.on("error", () => cleanup(websocket));
    send(websocket, {
      type: "hello",
      protocol: 1,
      connectionId,
      serverTime: new Date().toISOString(),
      heartbeatIntervalMs: settings.heartbeatIntervalMs,
      latestEventId: realtime.latestEventId,
      topics: [...state.allowed],
      maxMessageBytes: settings.maxMessageBytes,
      rateLimit: { messages: settings.rateLimitMessages, windowMs: settings.rateLimitWindowMs },
    });
  }

  async function upgrade(request: IncomingMessage, socket: Duplex, head: Buffer): Promise<void> {
    const url = new URL(request.url ?? "/", config.publicUrl);
    if (url.pathname !== "/api/events") {
      rejectUpgrade(socket, 404);
      return;
    }
    if (request.method !== "GET") {
      rejectUpgrade(socket, 400);
      return;
    }
    if (request.headers.origin !== origin || request.headers.authorization) {
      rejectUpgrade(socket, 403);
      return;
    }
    if ([...url.searchParams.keys()].length > 0) {
      rejectUpgrade(socket, 400);
      return;
    }
    if (closing || states.size >= settings.maxConnectionsTotal) {
      rejectUpgrade(socket, 503);
      return;
    }
    const response = new ServerResponse(request);
    try {
      await new Promise<void>((resolve, reject) => parser(request as Request, response as unknown as Response, (error?: unknown) => error ? reject(error) : resolve()));
      const sessionRequest = request as Request;
      const userId = sessionRequest.session?.userId;
      const sessionId = sessionRequest.sessionID;
      if (typeof userId !== "string" || !userId || !sessionId) {
        rejectUpgrade(socket, 401);
        return;
      }
      const authorization = await infrastructure.authorizeRealtimeConnection(userId);
      if (!authorization.allowed) {
        rejectUpgrade(socket, authorization.status);
        return;
      }
      if ((activeByUser.get(authorization.user.id) ?? 0) >= settings.maxConnectionsPerUser) {
        rejectUpgrade(socket, 429);
        return;
      }
      const user = authorization.user;
      sockets.handleUpgrade(request, socket, head, (websocket) => {
        register(websocket, user, sessionId);
      });
    } catch {
      rejectUpgrade(socket, 403);
    }
  }

  const heartbeatTimer = setInterval(() => {
    for (const [websocket, state] of states) {
      if (!state.alive) {
        websocket.terminate();
        continue;
      }
      state.alive = false;
      try {
        websocket.ping();
      } catch {
        websocket.terminate();
      }
    }
  }, settings.heartbeatIntervalMs);
  heartbeatTimer.unref?.();

  let sessionCheckRunning = false;
  const sessionTimer = setInterval(() => {
    if (sessionCheckRunning) return;
    sessionCheckRunning = true;
    void (async () => {
      const snapshot = [...states.entries()];
      for (const [websocket, state] of snapshot) {
        try {
          const stored = await readStoredSession(sessionStore, state.sessionId);
          if (!stored || stored.userId !== state.user.id) {
            websocket.close(4401, "Sesión expirada");
          }
        } catch {
          websocket.close(1011, "No se pudo validar la sesión");
        }
      }
    })().finally(() => { sessionCheckRunning = false; });
  }, settings.sessionCheckIntervalMs);
  sessionTimer.unref?.();

  function close(): void {
    if (closing) return;
    closing = true;
    clearInterval(heartbeatTimer);
    clearInterval(sessionTimer);
    const openSockets = [...states.keys()];
    for (const websocket of openSockets) {
      const state = states.get(websocket);
      if (state) state.unsubscribeHub();
      cleanup(websocket);
      try {
        websocket.close(1001, "Servidor cerrándose");
      } catch {
        websocket.terminate();
      }
    }
    sockets.close();
    if (openSockets.length) {
      const timer = setTimeout(() => {
        for (const websocket of openSockets) {
          if (websocket.readyState !== WebSocket.CLOSED) websocket.terminate();
        }
      }, 150);
      timer.unref?.();
    }
  }

  return { upgrade, close };
}

export function attachRealtimeGateway(
  server: HttpServer | HttpsServer,
  realtime: RealtimeHub,
  infrastructure: InfrastructureService,
  sessionStore: session.Store,
  options: RealtimeGatewayOptions = {},
) {
  const gateway = createRealtimeGateway(realtime, infrastructure, sessionStore, options);
  const detach = attachUpgradeRouter(server, { "/api/events": gateway.upgrade });
  return {
    close: () => {
      detach();
      gateway.close();
    },
  };
}
