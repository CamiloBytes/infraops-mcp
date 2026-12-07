import { useState } from "react";

export function useRevision() {
  const [revision, setRevision] = useState(0);
  return [revision, () => setRevision((value) => value + 1)] as const;
}

export type SessionFeedback = {
  showToast: (message: string, error?: boolean) => void;
  handleError: (error: unknown) => void;
  onExpired: () => void;
};
