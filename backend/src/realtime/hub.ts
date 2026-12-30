import { realtimeTopics, type RealtimeEvent, type RealtimeTopic } from "@infraops/contracts";

export interface RealtimeEventInput {
  topic: RealtimeTopic;
  type: string;
  payload: Record<string, unknown>;
  occurredAt?: string;
  serverId?: string | null;
  resourceId?: string | null;
  actorId?: string | null;
  requestedBy?: string | null;
}

export type RealtimePredicate = (event: RealtimeEvent) => boolean;
export type RealtimeListener = (event: RealtimeEvent) => void;

export interface RealtimeHubOptions {
  /** Número máximo de eventos retenidos para reproducción tras reconexión. */
  maxBuffer?: number;
  /** Tamaño máximo del evento serializado; los eventos demasiado grandes se descartan. */
  maxEventBytes?: number;
}

const validTopics = new Set<string>(realtimeTopics);

function normalizeId(value: string | null | undefined): string | null {
  return typeof value === "string" && value.length > 0 ? value.slice(0, 128) : null;
}

/**
 * Bus de eventos en memoria del proceso para el canal `/api/events`.
 * Mantiene una secuencia monótona, un buffer acotado de reproducción y
 * suscriptores con filtro de visibilidad. Los productores son best-effort:
 * publicar nunca debe interrumpir una operación de negocio.
 */
export class RealtimeHub {
  private readonly events: RealtimeEvent[] = [];
  private readonly listeners = new Set<{ predicate: RealtimePredicate; listener: RealtimeListener }>();
  private sequence = 0;
  private readonly maxBuffer: number;
  private readonly maxEventBytes: number;

  constructor(options: RealtimeHubOptions = {}) {
    this.maxBuffer = Math.max(1, Math.min(10_000, Math.trunc(options.maxBuffer ?? 500)));
    this.maxEventBytes = Math.max(512, Math.min(1024 * 1024, Math.trunc(options.maxEventBytes ?? 16 * 1024)));
  }

  get latestEventId(): number {
    return this.sequence;
  }

  publish(input: RealtimeEventInput): RealtimeEvent | null {
    if (!validTopics.has(input.topic) || !/^[a-z][a-z0-9_.-]{0,79}$/.test(input.type)) return null;
    const event: RealtimeEvent = {
      id: ++this.sequence,
      topic: input.topic,
      type: input.type,
      occurredAt: input.occurredAt ?? new Date().toISOString(),
      serverId: normalizeId(input.serverId),
      resourceId: normalizeId(input.resourceId),
      actorId: normalizeId(input.actorId),
      requestedBy: normalizeId(input.requestedBy),
      payload: input.payload,
    };
    let bytes = 0;
    try {
      bytes = Buffer.byteLength(JSON.stringify(event), "utf8");
    } catch {
      return null;
    }
    if (bytes > this.maxEventBytes) {
      console.error(`Evento de tiempo real descartado por tamaño (${bytes} bytes, tema ${event.topic}).`);
      return null;
    }
    this.events.push(event);
    if (this.events.length > this.maxBuffer) this.events.splice(0, this.events.length - this.maxBuffer);
    for (const subscription of [...this.listeners]) {
      try {
        if (subscription.predicate(event)) subscription.listener(event);
      } catch {
        console.error("Fallo un suscriptor interno de tiempo real.");
      }
    }
    return event;
  }

  subscribe(predicate: RealtimePredicate, listener: RealtimeListener): () => void {
    const subscription = { predicate, listener };
    this.listeners.add(subscription);
    return () => {
      this.listeners.delete(subscription);
    };
  }

  replay(sinceId: number, predicate: RealtimePredicate): { events: RealtimeEvent[]; resync: boolean } {
    if (!Number.isInteger(sinceId) || sinceId < 0) return { events: [], resync: true };
    const oldest = this.events[0]?.id ?? this.sequence + 1;
    const resync = sinceId < oldest - 1;
    return {
      events: this.events.filter((event) => event.id > sinceId && predicate(event)),
      resync,
    };
  }

  get size(): number {
    return this.events.length;
  }
}
