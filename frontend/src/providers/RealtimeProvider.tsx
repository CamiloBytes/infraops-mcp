import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { PublicUser, RealtimeConnectionStatus, RealtimeEvent, RealtimeTopic } from "@infraops/contracts";
import { ApiError, request } from "../api";
import { can } from "../permissions";
import { nextReconnectDelay, parseRealtimeServerMessage, realtimeEndpoint } from "../realtime";
import { useFeedback } from "./FeedbackProvider";
import { RealtimeContext, type RealtimeListener } from "./realtime-context";

interface RealtimeProviderProps {
  user: PublicUser;
  onExpired: () => void;
  onSessionRefresh?: () => void;
  children: ReactNode;
}

interface RegisteredListener {
  topics: Set<RealtimeTopic>;
  listener: RealtimeListener;
}

function operationSummary(event: RealtimeEvent): string {
  const payload = event.payload as Record<string, unknown>;
  const summary = typeof payload.summary === "string" ? payload.summary : null;
  const serverName = typeof payload.serverName === "string" ? payload.serverName : null;
  return [summary, serverName].filter(Boolean).join(" · ") || event.type;
}

export function RealtimeProvider({ user, onExpired, onSessionRefresh, children }: RealtimeProviderProps) {
  const { toast } = useFeedback();
  const [status, setStatus] = useState<RealtimeConnectionStatus>("connecting");
  const listenersRef = useRef(new Map<symbol, RegisteredListener>());
  const onExpiredRef = useRef(onExpired);
  const onSessionRefreshRef = useRef(onSessionRefresh);
  onExpiredRef.current = onExpired;
  onSessionRefreshRef.current = onSessionRefresh;

  const subscribe = useCallback((topics: readonly RealtimeTopic[], listener: RealtimeListener) => {
    const id = Symbol("realtime-listener");
    listenersRef.current.set(id, { topics: new Set(topics), listener });
    return () => {
      listenersRef.current.delete(id);
    };
  }, []);

  const contextValue = useMemo(() => ({ status, subscribe }), [status, subscribe]);

  useEffect(() => {
    let disposed = false;
    let manualClose = false;
    let sessionClosed = false;
    let attempt = 0;
    let socket: WebSocket | null = null;
    let reconnectTimer: number | undefined;
    let heartbeatTimer: number | undefined;
    let pongTimer: number | undefined;
    let awaitingPong = false;
    let lastEventId: number | null = null;
    let lastMessageAt = Date.now();
    let allowedTopics: RealtimeTopic[] = [];
    const listeners = listenersRef.current;

    function setConnectionStatus(next: RealtimeConnectionStatus) {
      if (!disposed) setStatus((current) => current === next ? current : next);
    }

    function clearTimers() {
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
      if (heartbeatTimer !== undefined) window.clearInterval(heartbeatTimer);
      if (pongTimer !== undefined) window.clearTimeout(pongTimer);
      reconnectTimer = undefined;
      heartbeatTimer = undefined;
      pongTimer = undefined;
      awaitingPong = false;
    }

    function dispatch(event?: RealtimeEvent) {
      for (const registered of [...listeners.values()]) {
        if (event && !registered.topics.has(event.topic)) continue;
        try {
          registered.listener(event);
        } catch {
          // Un suscriptor local no debe interrumpir el canal ni a los demás suscriptores.
        }
      }
    }

    function notify(event: RealtimeEvent) {
      if (event.topic === "users" && event.resourceId === user.id && event.type === "user.updated") {
        onSessionRefreshRef.current?.();
      }
      if (event.topic !== "operations") return;
      const payload = event.payload as Record<string, unknown>;
      const requestedBy = typeof payload.requestedBy === "string" ? payload.requestedBy : event.requestedBy;
      const summary = operationSummary(event);
      const isRequester = requestedBy === user.id;
      const isSelfAction = event.actorId === user.id;
      if (isSelfAction) return;
      if (event.type === "operation.requested") {
        if (!isRequester && can(user, "actions:approve")) {
          toast("Nueva solicitud pendiente de aprobación", { tone: "info", description: summary });
        }
      } else if (event.type === "operation.approval.recorded") {
        if (isRequester) {
          const count = typeof payload.approvalCount === "number" ? payload.approvalCount : null;
          const required = typeof payload.requiredApprovals === "number" ? payload.requiredApprovals : null;
          const progress = count !== null && required !== null ? ` (${count}/${required})` : "";
          toast(`Aprobación registrada${progress}`, { tone: "info", description: summary });
        }
      } else if (event.type === "operation.approved") {
        if (isRequester) toast("Tu solicitud fue aprobada", { tone: "info", description: summary });
      } else if (event.type === "operation.rejected" || event.type === "operation.cancelled") {
        if (isRequester) toast(event.type === "operation.rejected" ? "Tu solicitud fue rechazada" : "Tu solicitud fue cancelada", { tone: "info", description: summary });
      } else if (event.type === "operation.succeeded") {
        if (isRequester) toast("Operación completada", { description: summary });
      } else if (event.type === "operation.failed") {
        if (isRequester) toast("La operación falló", { tone: "error", description: summary });
      }
    }

    function sendJson(message: unknown): boolean {
      if (!socket || socket.readyState !== WebSocket.OPEN) return false;
      try {
        socket.send(JSON.stringify(message));
        return true;
      } catch {
        return false;
      }
    }

    function stopHeartbeat() {
      if (heartbeatTimer !== undefined) window.clearInterval(heartbeatTimer);
      if (pongTimer !== undefined) window.clearTimeout(pongTimer);
      heartbeatTimer = undefined;
      pongTimer = undefined;
      awaitingPong = false;
    }

    function startHeartbeat(intervalMs: number) {
      stopHeartbeat();
      const interval = Math.max(10_000, Math.min(25_000, intervalMs || 25_000));
      heartbeatTimer = window.setInterval(() => {
        if (!socket || socket.readyState !== WebSocket.OPEN) return;
        if (awaitingPong) {
          socket.close(4000, "Sin respuesta del servidor");
          return;
        }
        awaitingPong = true;
        sendJson({ type: "ping", t: Date.now() });
        pongTimer = window.setTimeout(() => {
          if (awaitingPong && socket && socket.readyState === WebSocket.OPEN) socket.close(4000, "Sin respuesta del servidor");
        }, Math.min(8_000, interval));
      }, interval);
    }

    function resetHeartbeat(intervalMs: number) {
      if (heartbeatTimer === undefined) startHeartbeat(intervalMs);
    }

    async function checkSession() {
      try {
        await request<{ user: PublicUser }>("/api/auth/me");
      } catch (error) {
        if (error instanceof ApiError && error.code === "UNAUTHENTICATED") {
          sessionClosed = true;
          setConnectionStatus("offline");
          onExpiredRef.current();
        }
      }
    }

    function scheduleReconnect() {
      if (disposed || manualClose || sessionClosed || reconnectTimer !== undefined) return;
      setConnectionStatus(navigator.onLine === false ? "offline" : "reconnecting");
      const delay = nextReconnectDelay(attempt);
      attempt += 1;
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = undefined;
        connect();
      }, delay);
    }

    function handleMessage(raw: string) {
      lastMessageAt = Date.now();
      const message = parseRealtimeServerMessage(raw);
      if (!message) return;
      if (message.type === "hello") {
        if (message.protocol !== 1) {
          socket?.close(1002, "Protocolo no compatible");
          return;
        }
        attempt = 0;
        allowedTopics = message.topics;
        setConnectionStatus("connected");
        if (lastEventId === null || message.latestEventId < lastEventId) {
          if (lastEventId !== null && message.latestEventId < lastEventId) dispatch();
          lastEventId = message.latestEventId;
        }
        startHeartbeat(message.heartbeatIntervalMs);
        if (allowedTopics.length > 0) {
          sendJson({
            type: "subscribe",
            topics: allowedTopics,
            ...(lastEventId !== null ? { since: lastEventId } : {}),
          });
        }
        return;
      }
      if (message.type === "pong") {
        awaitingPong = false;
        if (pongTimer !== undefined) window.clearTimeout(pongTimer);
        pongTimer = undefined;
        return;
      }
      if (message.type === "resync") {
        lastEventId = message.latestEventId;
        dispatch();
        return;
      }
      if (message.type === "event") {
        const { event } = message;
        if (lastEventId !== null && event.id <= lastEventId) return;
        lastEventId = event.id;
        resetHeartbeat(25_000);
        dispatch(event);
        notify(event);
      }
    }

    function connect() {
      if (disposed || manualClose || sessionClosed) return;
      clearTimers();
      const previous = socket;
      socket = null;
      if (previous) {
        previous.onclose = null;
        previous.onerror = null;
        previous.onmessage = null;
        previous.onopen = null;
        try { previous.close(1000, "Reconectando"); } catch { /* ignorar */ }
      }
      if (navigator.onLine === false) {
        setConnectionStatus("offline");
        scheduleReconnect();
        return;
      }
      setConnectionStatus(attempt === 0 ? "connecting" : "reconnecting");
      let current: WebSocket;
      try {
        current = new WebSocket(realtimeEndpoint(window.location));
      } catch {
        scheduleReconnect();
        return;
      }
      socket = current;
      current.onopen = () => {
        lastMessageAt = Date.now();
      };
      current.onmessage = (event) => {
        if (disposed || socket !== current || typeof event.data !== "string") return;
        if (event.data.length > 65_536) return;
        handleMessage(event.data);
      };
      current.onerror = () => {
        // El cierre posterior decide la reconexión o el fin de sesión.
      };
      current.onclose = (event) => {
        if (socket === current) socket = null;
        stopHeartbeat();
        if (disposed || manualClose) return;
        if (event.code === 4401) {
          sessionClosed = true;
          setConnectionStatus("offline");
          onExpiredRef.current();
          return;
        }
        if (event.code === 1000 && event.reason === "Reconectando") return;
        if (event.code !== 1006 || navigator.onLine !== false) void checkSession();
        scheduleReconnect();
      };
    }

    function reconnectNow() {
      if (disposed || manualClose || sessionClosed) return;
      if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) return;
      attempt = 0;
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
      reconnectTimer = undefined;
      connect();
    }

    function handleOffline() {
      if (disposed || manualClose) return;
      setConnectionStatus("offline");
      if (socket) {
        try { socket.close(1000, "Sin red"); } catch { /* ignorar */ }
      }
    }

    function handleVisibility() {
      if (document.visibilityState === "visible" && Date.now() - lastMessageAt > 60_000) reconnectNow();
    }

    window.addEventListener("online", reconnectNow);
    window.addEventListener("offline", handleOffline);
    document.addEventListener("visibilitychange", handleVisibility);
    connect();

    return () => {
      disposed = true;
      manualClose = true;
      clearTimers();
      window.removeEventListener("online", reconnectNow);
      window.removeEventListener("offline", handleOffline);
      document.removeEventListener("visibilitychange", handleVisibility);
      if (socket) {
        const closing = socket;
        socket = null;
        closing.onclose = null;
        closing.onerror = null;
        closing.onmessage = null;
        try { closing.close(1000, "Desmontando"); } catch { /* ignorar */ }
      }
      listeners.clear();
    };
  }, [toast, user, user.id]);

  return <RealtimeContext.Provider value={contextValue}>{children}</RealtimeContext.Provider>;
}
