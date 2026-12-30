import type { RealtimeEvent, RealtimeTopic } from "@infraops/contracts";

export const realtimeReconnectBaseMs = 500;
export const realtimeReconnectMaxMs = 30_000;

export type RealtimeServerMessage =
  | {
    type: "hello";
    protocol: number;
    connectionId: string;
    serverTime: string;
    heartbeatIntervalMs: number;
    latestEventId: number;
    topics: RealtimeTopic[];
    maxMessageBytes: number;
    rateLimit: { messages: number; windowMs: number };
  }
  | { type: "subscribed"; topics: RealtimeTopic[]; serverIds: string[] | null; since: number | null; latestEventId: number }
  | { type: "unsubscribed"; topics: RealtimeTopic[] }
  | { type: "resync"; latestEventId: number }
  | { type: "event"; event: RealtimeEvent }
  | { type: "pong"; t: number | null; serverTime: string }
  | { type: "error"; code: string; message: string; topics?: string[] };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isTopic(value: unknown): value is RealtimeTopic {
  return typeof value === "string" && [
    "operations", "actions", "file_changes", "servers", "cloud", "users", "settings", "tokens", "audit",
  ].includes(value);
}

function isTopics(value: unknown): value is RealtimeTopic[] {
  return Array.isArray(value) && value.every(isTopic);
}

/** URL del canal de eventos; deriva el esquema seguro desde la página actual. */
export function realtimeEndpoint(location: Pick<Location, "protocol" | "host">): string {
  const scheme = location.protocol === "https:" ? "wss:" : "ws:";
  return `${scheme}//${location.host}/api/events`;
}

/** Backoff exponencial con jitter para reconexiones; nunca supera `realtimeReconnectMaxMs`. */
export function nextReconnectDelay(attempt: number, random: () => number = Math.random): number {
  const normalizedAttempt = Math.max(0, Math.min(10, Math.trunc(attempt) || 0));
  const exponential = Math.min(realtimeReconnectMaxMs, realtimeReconnectBaseMs * 2 ** normalizedAttempt);
  const jitter = 0.75 + 0.5 * Math.min(1, Math.max(0, random()));
  return Math.max(100, Math.round(exponential * jitter));
}

/** Valida el envoltorio del servidor antes de tocar el estado de React. */
export function parseRealtimeServerMessage(raw: string): RealtimeServerMessage | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!isRecord(parsed) || typeof parsed.type !== "string") return null;
  switch (parsed.type) {
    case "hello": {
      if (
        typeof parsed.protocol !== "number"
        || typeof parsed.connectionId !== "string"
        || typeof parsed.serverTime !== "string"
        || typeof parsed.heartbeatIntervalMs !== "number"
        || typeof parsed.latestEventId !== "number"
        || !isTopics(parsed.topics)
        || typeof parsed.maxMessageBytes !== "number"
        || !isRecord(parsed.rateLimit)
        || typeof parsed.rateLimit.messages !== "number"
        || typeof parsed.rateLimit.windowMs !== "number"
      ) return null;
      return parsed as unknown as RealtimeServerMessage;
    }
    case "subscribed":
      return isTopics(parsed.topics)
        && (parsed.serverIds === null || (Array.isArray(parsed.serverIds) && parsed.serverIds.every((id) => typeof id === "string")))
        && (parsed.since === null || typeof parsed.since === "number")
        && typeof parsed.latestEventId === "number"
        ? parsed as unknown as RealtimeServerMessage
        : null;
    case "unsubscribed":
      return isTopics(parsed.topics) ? parsed as unknown as RealtimeServerMessage : null;
    case "resync":
      return typeof parsed.latestEventId === "number" ? parsed as unknown as RealtimeServerMessage : null;
    case "pong":
      return (parsed.t === null || typeof parsed.t === "number") && typeof parsed.serverTime === "string"
        ? parsed as unknown as RealtimeServerMessage
        : null;
    case "error":
      return typeof parsed.code === "string" && typeof parsed.message === "string"
        ? parsed as unknown as RealtimeServerMessage
        : null;
    case "event": {
      if (!isRecord(parsed.event)) return null;
      const event = parsed.event;
      if (
        typeof event.id !== "number"
        || typeof event.type !== "string"
        || typeof event.occurredAt !== "string"
        || !isTopic(event.topic)
        || !isRecord(event.payload)
        || !(event.serverId === null || typeof event.serverId === "string")
        || !(event.resourceId === null || typeof event.resourceId === "string")
        || !(event.actorId === null || typeof event.actorId === "string")
        || !(event.requestedBy === null || typeof event.requestedBy === "string")
      ) return null;
      return parsed as unknown as RealtimeServerMessage;
    }
    default:
      return null;
  }
}

export function realtimeTopicsLabel(topics: readonly RealtimeTopic[]): string {
  return topics.join(", ");
}
