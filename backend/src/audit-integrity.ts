import { createHash } from "node:crypto";

export const AUDIT_GENESIS_HASH = "0".repeat(64);

export type AuditHashRecord = {
  chainIndex: number;
  previousHash: string;
  actorId: string | null;
  eventType: string;
  targetType: string | null;
  targetId: string | null;
  details: unknown;
  createdAt: Date | string;
};

export type AuditChainRecord = Omit<AuditHashRecord, "chainIndex" | "previousHash" | "actorId"> & {
  chainIndex?: number | null;
  previousHash?: string | null;
  actorId?: string | null;
  hash?: string | null;
};

export type AuditVerification = {
  valid: boolean;
  checked: number;
  firstChainIndex: number | null;
  lastChainIndex: number | null;
  lastHash: string | null;
  brokenAt: number | null;
  reason: "sequence_gap" | "previous_hash_mismatch" | "hash_mismatch" | null;
};

function canonicalize(value: unknown): string {
  if (value === undefined) return "null";
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, entry]) => entry !== undefined)
    .sort(([left], [right]) => left.localeCompare(right));
  return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${canonicalize(entry)}`).join(",")}}`;
}

export function computeAuditHash(record: AuditHashRecord): string {
  const payload = [
    record.chainIndex,
    record.previousHash,
    record.actorId,
    record.eventType,
    record.targetType,
    record.targetId,
    canonicalize(record.details ?? {}),
    new Date(record.createdAt).toISOString(),
  ];
  return createHash("sha256").update(JSON.stringify(payload)).digest("hex");
}

export function verifyAuditChain(entries: AuditChainRecord[]): AuditVerification {
  const chain = entries
    .filter((entry): entry is AuditChainRecord & { chainIndex: number; hash: string } => typeof entry.chainIndex === "number" && typeof entry.hash === "string")
    .sort((left, right) => left.chainIndex - right.chainIndex);
  const firstChainIndex = chain[0]?.chainIndex ?? null;
  let expectedPrevious = AUDIT_GENESIS_HASH;
  let expectedIndex = 1;
  let checked = 0;
  let lastHash: string | null = null;
  let lastChainIndex: number | null = null;

  for (const entry of chain) {
    if (entry.chainIndex !== expectedIndex) {
      return { valid: false, checked, firstChainIndex, lastChainIndex, lastHash, brokenAt: entry.chainIndex, reason: "sequence_gap" };
    }
    if (entry.previousHash !== expectedPrevious) {
      return { valid: false, checked, firstChainIndex, lastChainIndex, lastHash, brokenAt: entry.chainIndex, reason: "previous_hash_mismatch" };
    }
    const recomputed = computeAuditHash({
      chainIndex: entry.chainIndex,
      previousHash: expectedPrevious,
      actorId: entry.actorId ?? null,
      eventType: entry.eventType,
      targetType: entry.targetType ?? null,
      targetId: entry.targetId ?? null,
      details: entry.details ?? {},
      createdAt: entry.createdAt,
    });
    if (recomputed !== entry.hash) {
      return { valid: false, checked, firstChainIndex, lastChainIndex, lastHash, brokenAt: entry.chainIndex, reason: "hash_mismatch" };
    }
    checked += 1;
    expectedIndex += 1;
    expectedPrevious = entry.hash;
    lastHash = entry.hash;
    lastChainIndex = entry.chainIndex;
  }

  return { valid: true, checked, firstChainIndex, lastChainIndex, lastHash, brokenAt: null, reason: null };
}
