export class ApiError extends Error {
  constructor(message: string, readonly code: string) {
    super(message);
  }
}

export async function request<T>(url: string, options: RequestInit = {}): Promise<T> {
  let response: Response;
  try {
    response = await fetch(url, {
      credentials: "same-origin",
      ...options,
      headers: { "content-type": "application/json", ...options.headers },
    });
  } catch (error) {
    if (options.signal?.aborted) throw error;
    throw new ApiError("No se pudo conectar con InfraOps.", "UNAVAILABLE");
  }
  if (response.status === 204) return undefined as T;
  if (response.status >= 500) throw new ApiError("InfraOps no está disponible.", "UNAVAILABLE");
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const code = response.status === 401 ? "UNAUTHENTICATED" : response.status === 403 ? "FORBIDDEN" : "REQUEST_FAILED";
    throw new ApiError(body?.error ?? "No se pudo completar la solicitud.", code);
  }
  if (!body) throw new ApiError("InfraOps devolvió una respuesta inválida.", "UNAVAILABLE");
  return body as T;
}

export async function gql<T>(query: string, variables: Record<string, unknown> = {}, signal?: AbortSignal): Promise<T> {
  const body = await request<{ data: T; errors?: Array<{ message: string; extensions?: { code?: string } }> }>("/graphql", {
    method: "POST", body: JSON.stringify({ query, variables }), signal,
  });
  const error = body.errors?.[0];
  if (error) throw new ApiError(error.message, error.extensions?.code ?? "GRAPHQL_ERROR");
  return body.data;
}
