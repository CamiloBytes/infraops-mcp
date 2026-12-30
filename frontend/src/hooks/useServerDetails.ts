import { useCallback, useEffect, useRef, useState } from "react";
import type { ConnectionCheck, HealthSnapshot, PublicServer, PublicUser, ServiceInfo } from "@infraops/contracts";
import { ApiError, gql } from "../api";
import { can } from "../permissions";
import { useQuery } from "./useQuery";
import { useRealtimeEvent } from "./useRealtime";

const healthQuery = `query($id: ID!) { serverHealth(id: $id) { hostname os uptime cpuLoad memory disk } }`;
const servicesQuery = `query($id: ID!) { services(serverId: $id) { name state description } }`;
const connectionQuery = `query($id: ID!) { checkServerConnection(serverId: $id) { connected message } }`;

export function useServerDetails(server: PublicServer, user: PublicUser, onExpired: () => void) {
  const [healthRevision, setHealthRevision] = useState(0);
  const [servicesRevision, setServicesRevision] = useState(0);
  const [checking, setChecking] = useState(false);
  const [connection, setConnection] = useState<ConnectionCheck>();
  const [connectionError, setConnectionError] = useState<ApiError>();
  const [terminalOpen, setTerminalOpen] = useState(false);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => {
    controller.current?.abort();
    setChecking(false);
    setConnection(undefined);
    setConnectionError(undefined);
    setTerminalOpen(false);
    return () => controller.current?.abort();
  }, [server.id]);

  const canReadHealth = can(user, "servers:health");
  const canReadServices = can(user, "services:read");
  const canOpenTerminal = server.connector === "ssh" && (user.role === "root" || user.role === "admin")
    && can(user, "servers:terminal") && can(user, "servers:read") && can(user, "servers:connect");
  const health = useQuery<{ serverHealth: HealthSnapshot }>(healthQuery, canReadHealth, healthRevision, onExpired, server.id);
  const services = useQuery<{ services: ServiceInfo[] }>(servicesQuery, canReadServices, servicesRevision, onExpired, server.id);
  const refreshHealth = useCallback(() => setHealthRevision((value) => value + 1), []);
  const refreshServices = useCallback(() => setServicesRevision((value) => value + 1), []);

  useRealtimeEvent(["operations", "servers", "actions"], (event) => {
    if (!event || event.serverId !== server.id) return;
    if (event.topic === "servers" || event.type === "operation.succeeded" || event.type === "operation.failed" || event.topic === "actions") {
      if (canReadHealth) refreshHealth();
      if (canReadServices) refreshServices();
    }
  }, canReadHealth || canReadServices);

  const checkConnection = useCallback(async () => {
    controller.current?.abort();
    const operation = new AbortController();
    controller.current = operation;
    setChecking(true);
    setConnection(undefined);
    setConnectionError(undefined);
    setTerminalOpen(false);
    try {
      const result = await gql<{ checkServerConnection: ConnectionCheck }>(connectionQuery, { id: server.id }, operation.signal);
      if (!operation.signal.aborted) setConnection(result.checkServerConnection);
    } catch (error) {
      if (operation.signal.aborted) return;
      if (error instanceof ApiError && error.code === "UNAUTHENTICATED") onExpired();
      else setConnectionError(error instanceof ApiError ? error : new ApiError("No se pudo comprobar la conexión.", "UNAVAILABLE"));
    } finally {
      if (!operation.signal.aborted) setChecking(false);
    }
  }, [onExpired, server.id]);

  const openTerminal = useCallback(() => setTerminalOpen(true), []);
  const closeTerminal = useCallback(() => setTerminalOpen(false), []);

  return {
    canReadHealth, canReadServices, canOpenTerminal,
    health, services, refreshHealth, refreshServices,
    checking, connection, connectionError, checkConnection,
    terminalOpen, openTerminal, closeTerminal,
  };
}
