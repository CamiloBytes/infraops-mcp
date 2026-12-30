import assert from "node:assert/strict";
import { test } from "node:test";

const { nextReconnectDelay, parseRealtimeServerMessage, realtimeEndpoint } = await import("../src/realtime.ts");

test("realtime frontend: deriva endpoint ws/wss y backoff acotado con jitter", () => {
  assert.equal(realtimeEndpoint({ protocol: "https:", host: "infraops.example:3000" }), "wss://infraops.example:3000/api/events");
  assert.equal(realtimeEndpoint({ protocol: "http:", host: "localhost:3000" }), "ws://localhost:3000/api/events");
  assert.equal(nextReconnectDelay(0, () => 0.5), 500);
  assert.equal(nextReconnectDelay(1, () => 0.5), 1000);
  assert.equal(nextReconnectDelay(100, () => 0), 22500);
  assert.equal(nextReconnectDelay(100, () => 1), 37500);
  assert.ok(nextReconnectDelay(-5, () => 0.5) >= 500);
});

test("realtime frontend: valida mensajes del servidor y descarta payloads inválidos", () => {
  const hello = parseRealtimeServerMessage(JSON.stringify({
    type: "hello", protocol: 1, connectionId: "c1", serverTime: "2026-12-30T00:00:00.000Z",
    heartbeatIntervalMs: 25000, latestEventId: 7, topics: ["operations", "tokens"], maxMessageBytes: 4096,
    rateLimit: { messages: 60, windowMs: 10000 },
  }));
  assert.equal(hello?.type, "hello");
  const event = parseRealtimeServerMessage(JSON.stringify({
    type: "event",
    event: {
      id: 8, topic: "operations", type: "operation.approved", occurredAt: "2026-12-30T00:00:01.000Z",
      serverId: "s1", resourceId: "op1", actorId: "u1", requestedBy: "u2", payload: { summary: "ok" },
    },
  }));
  assert.equal(event?.type, "event");
  assert.equal(event?.event.id, 8);
  assert.equal(parseRealtimeServerMessage("no-json"), null);
  assert.equal(parseRealtimeServerMessage(JSON.stringify({ type: "hello", protocol: 1 })), null);
  assert.equal(parseRealtimeServerMessage(JSON.stringify({ type: "event", event: { id: 1, topic: "inventado" } })), null);
  assert.equal(parseRealtimeServerMessage(JSON.stringify({ type: "pong", t: 1, serverTime: "x" }))?.type, "pong");
  assert.equal(parseRealtimeServerMessage(JSON.stringify({ type: "resync", latestEventId: 3 }))?.type, "resync");
});
