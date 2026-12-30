import { createContext, useContext } from "react";
import type { RealtimeConnectionStatus, RealtimeEvent, RealtimeTopic } from "@infraops/contracts";

export type RealtimeListener = (event?: RealtimeEvent) => void;

export interface RealtimeContextValue {
  status: RealtimeConnectionStatus;
  subscribe: (topics: readonly RealtimeTopic[], listener: RealtimeListener) => () => void;
}

const noop = () => undefined;

export const RealtimeContext = createContext<RealtimeContextValue>({
  status: "offline",
  subscribe: () => noop,
});

export function useRealtimeContext(): RealtimeContextValue {
  return useContext(RealtimeContext);
}
