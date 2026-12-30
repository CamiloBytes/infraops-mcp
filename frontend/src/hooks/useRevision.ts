import { useCallback, useState } from "react";
import type { RealtimeTopic } from "@infraops/contracts";
import { useRealtimeRevision } from "./useRealtime";

export function useRevision(topics: readonly RealtimeTopic[] = []) {
  const [revision, setRevision] = useState(0);
  const liveRevision = useRealtimeRevision(topics);
  const refresh = useCallback(() => setRevision((value) => value + 1), []);
  return [revision + liveRevision, refresh] as const;
}

export type SessionFeedback = {
  showToast: (message: string, error?: boolean) => void;
  handleError: (error: unknown) => void;
  onExpired: () => void;
};
