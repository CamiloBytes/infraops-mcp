export interface OperationNotificationPayload {
  event: string;
  operationId: string;
  operationType: string;
  serverId: string;
  serverName: string;
  status: string;
  target: string | null;
  summary: string | null;
  approvalCount: number | null;
  requiredApprovals: number | null;
  actorId: string | null;
  timestamp: string;
}

export function validWebhookUrls(urls: readonly string[]): string[] {
  const result: string[] = [];
  for (const raw of urls) {
    try {
      const url = new URL(raw);
      if (url.protocol === "https:" || url.protocol === "http:") result.push(url.toString());
    } catch {
      // URL inválida: se ignora sin exponer el valor en logs.
    }
  }
  return result.slice(0, 10);
}

/**
 * Envía una notificación JSON best-effort a los webhooks configurados.
 * Nunca bloquea ni propaga errores del receptor y no registra la URL (puede contener tokens).
 */
export async function sendWebhookNotifications(
  urls: readonly string[],
  payload: OperationNotificationPayload,
  fetchImpl: typeof fetch = fetch,
): Promise<{ attempted: number; succeeded: number }> {
  const targets = validWebhookUrls(urls);
  if (!targets.length) return { attempted: 0, succeeded: 0 };
  const results = await Promise.allSettled(targets.map(async (url) => {
    const response = await fetchImpl(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) throw new Error(`webhook status ${response.status}`);
  }));
  let succeeded = 0;
  for (const result of results) {
    if (result.status === "fulfilled") succeeded += 1;
    else console.error("No se pudo entregar una notificación webhook de operación.");
  }
  return { attempted: targets.length, succeeded };
}
