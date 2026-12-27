-- Garantiza como máximo una operación aprobada/en ejecución por servidor.
-- Las operaciones pendientes, rechazadas, completadas o fallidas no quedan limitadas.
CREATE UNIQUE INDEX "operation_requests_one_active_per_server_idx"
  ON "operation_requests" ("server_id")
  WHERE "status" = 'approved';
