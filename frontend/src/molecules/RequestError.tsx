import type { ApiError } from "../api";

export function RequestError({ error, retry }: { error: ApiError; retry: () => void }) {
  return <div role="alert" className="empty-state">
    <p>{error.code === "FORBIDDEN" ? "No tienes permiso para esta operación." : error.message}</p>
    {error.code !== "FORBIDDEN" && <button className="button outline" onClick={retry}>Reintentar</button>}
  </div>;
}
