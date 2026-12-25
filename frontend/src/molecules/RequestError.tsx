import type { ApiError } from "../api";
import { Button } from "../atoms";

export function RequestError({ error, retry }: { error: ApiError; retry: () => void }) {
  return (
    <div role="alert" className="px-6 py-12 text-center text-muted">
      <p>{error.code === "FORBIDDEN" ? "No tienes permiso para esta operación." : error.message}</p>
      {error.code !== "FORBIDDEN" && <Button variant="outline" className="mt-3" onClick={retry}>Reintentar</Button>}
    </div>
  );
}
