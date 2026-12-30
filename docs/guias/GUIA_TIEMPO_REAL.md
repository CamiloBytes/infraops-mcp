# Guía del canal de tiempo real (WebSocket)

InfraOps expone un canal WebSocket autenticado en **`/api/events`** para que el panel refleje cambios sin recargar. La terminal SSH interactiva usa el mismo servidor WebSocket en `/api/terminal`; ambos comparten un enrutador único de upgrades y sesión humana.

## Qué actualiza en vivo

| Tema | Permiso base | Eventos | Qué refresca en el panel |
| --- | --- | --- | --- |
| `operations` | `servers:read` | `operation.requested`, `operation.approval.recorded`, `operation.approved`, `operation.running`, `operation.succeeded`, `operation.failed`, `operation.rejected`, `operation.cancelled`, `operation.retry.*` | Aprobaciones, resumen, trabajos e historial del servidor. |
| `actions` | `servers:read` | `action.requested`, `action.approved`, `action.rejected` | Aprobaciones y detalle de servidor. |
| `file_changes` | `servers:read` | `file_change.requested`, `approved`, `rejected`, `succeeded`, `failed` | Aprobaciones de archivos y permisos. |
| `servers` | `servers:read` | `server.updated` (alta, edición, eliminación, raíces permitidas) | Inventario, detalle, usuarios/alcance y carpetas permitidas. |
| `cloud` | `cloud:read` | `cloud.instance.updated`, `cloud.action.updated` | Página AWS/Azure y solicitudes cloud. |
| `users` | `users:read` | `user.updated` | Usuarios, permisos y políticas. |
| `settings` | `settings:manage` | `settings.updated` | Certificados, ventanas de operación, roles y permisos. |
| `tokens` | sesión propia | `token.updated` (solo eventos propios) | Página de acceso MCP. |
| `audit` | `audit:read` | `audit.appended` (metadatos sin `details`) | Página de auditoría. |

Cada evento se vuelve a filtrar en el servidor por permiso efectivo, alcance (`allowedServerIds`) y propiedad: un usuario sin `actions:approve` solo recibe eventos de sus propias solicitudes; sin `servers:files:write`/`servers:shares:manage` solo recibe sus propios cambios de archivos; una sesión restringida no recibe eventos de servidores fuera de su alcance.

## Seguridad del upgrade

- Método `GET`, pathname exacto `/api/events`, sin query string y sin cabecera `Authorization`.
- `Origin` debe coincidir exactamente con el origen de `PUBLIC_URL`.
- Sesión humana mediante cookie `infraops.sid`; nunca se aceptan tokens MCP para este canal.
- Límite de conexiones por usuario (6 por defecto) y global (500); exceso → `429`.
- La sesión se revalida periódicamente contra el almacén de sesiones (30 s); si se cierra sesión o expira, el socket se cierra con código **`4401`**.
- Límite de mensajes (60 por 10 s por conexión), tamaño máximo de mensaje (4 KiB), máximo de mensajes inválidos (5) y protección de backpressure (`256 KiB` de buffer; cliente lento se termina).
- Heartbeat por frames `ping`/`pong` cada 25 s y `ping`/`pong` de aplicación para detectar proxies que cortan conexiones inactivas.
- Los eventos nunca incluyen credenciales, tokens, contraseñas, llaves privadas ni `details` de auditoría; los payloads tienen tamaño máximo (16 KiB) y los demasiado grandes se descartan.

## Protocolo

El servidor inicia con `hello`:

```json
{
  "type": "hello",
  "protocol": 1,
  "connectionId": "uuid",
  "serverTime": "2026-12-30T01:00:00.000Z",
  "heartbeatIntervalMs": 25000,
  "latestEventId": 42,
  "topics": ["operations", "actions", "file_changes", "servers", "cloud", "users", "settings", "tokens", "audit"],
  "maxMessageBytes": 4096,
  "rateLimit": { "messages": 60, "windowMs": 10000 }
}
```

`topics` contiene solo los temas permitidos para la persona. El cliente se suscribe con:

```json
{ "type": "subscribe", "topics": ["operations", "servers"], "since": 41 }
```

- `since` es opcional y permite reproducir eventos perdidos desde el último `id` recibido.
- `serverIds` es opcional (lista de UUID) para acotar eventos con servidor asociado; los eventos globales (sin servidor) siguen llegando.
- El servidor responde `subscribed`; si el buffer de reproducción ya no conserva eventos desde `since`, envía `resync` para que el panel refresque todas sus consultas.
- Tras `subscribed`, cada evento llega como `{ "type": "event", "event": { ... } }`; el cliente descarta duplicados por `id`.
- `ping` del cliente recibe `pong`. Errores de protocolo llegan como `error` con `code` (`INVALID_MESSAGE`, `FORBIDDEN_TOPIC`, `RATE_LIMITED`).
- Al reconectar, el cliente envía `since` con el último `id` visto; si el servidor reinició y su secuencia es menor, el cliente detecta el retroceso y refresca todo.

## Publicación de eventos

- `OperationEngine` publica el ciclo de vida de operaciones (`requested`, `approval.recorded`, `approved`, `running`, `succeeded`/`failed`/`cancelled`/`rejected`/`retry.scheduled`) con `serverId`, `resourceId`, `requestedBy`, `actorId` y resumen del plan (sin parámetros sensibles).
- `InfrastructureService` y `FileChanges` publican acciones de servicio y cambios de archivos con su `requestedBy` y estado.
- El repositorio de infraestructura se instrumenta con un decorador que convierte cada `addAudit` exitoso en un evento `audit.appended` y, según el tipo, una invalidación de dominio (`user.updated`, `settings.updated`, `token.updated`, `server.updated`).
- El repositorio cloud se instrumenta para emitir `audit.appended`, `cloud.instance.updated` y `cloud.action.updated` después de sus transacciones.

## Backend: piezas principales

- `backend/src/realtime/hub.ts` (`RealtimeHub`): secuencia monótona, buffer circular de 500 eventos, `subscribe` con predicado y `replay(since)` con detección de `resync`.
- `backend/src/realtime/visibility.ts`: `allowedRealtimeTopics(user)` e `isRealtimeEventVisible(user, event)`.
- `backend/src/controllers/realtime-controller.ts`: gateway `/api/events`, autenticación de sesión, protocolo, heartbeats, rate limit, revalidación de sesión y cierre ordenado.
- `backend/src/controllers/websocket-router.ts`: enruta `/api/terminal` y `/api/events` en un único listener `upgrade`; cualquier otra ruta recibe `404`.
- `app.ts` crea o acepta un `RealtimeHub` (`app.locals.realtime`), instrumenta el repositorio y lo inyecta en `InfrastructureService`; `start.ts` comparte el mismo hub con el worker de operaciones y monta ambos gateways.

> El hub es en memoria del proceso. La instalación actual ejecuta un único proceso Node; si en el futuro se despliegan réplicas, el hub debe respaldarse con un bus compartido (por ejemplo Redis Pub/Sub o PostgreSQL `LISTEN/NOTIFY`) manteniendo la misma interface.

## Frontend: comportamiento

- `RealtimeProvider` se monta dentro de la sesión autenticada (`RequireSession`) y se desmonta al cerrar sesión; usa la cookie de sesión y `wss://`/`ws://` según la página.
- Reconexión exponencial con jitter (500 ms a 30 s), reintento inmediato al volver la red (`online`), heartbeat de aplicación y detección de sesión expirada (`4401` o `UNAUTHENTICATED` en `/api/auth/me`).
- Los suscriptores se registran con `useRealtimeEvent`/`useRealtimeInvalidation`/`useRealtimeRevision`; los hooks de datos (`useApprovals`, `useInventory`, `useCloudInventory`, `useUserPolicies`, `useMcpAccess`, `useRevision`) se refrescan solos con debounce (60–80 ms).
- `useQuery` y `usePanelResource` conservan los datos visibles mientras revalidan (sin parpadeo de esqueletos); un `resync` refresca todos los suscriptores.
- La cabecera muestra el indicador **Tiempo real / Reconectando / Sin tiempo real**; las operaciones generan avisos locales cuando otro usuario solicita, aprueba, rechaza, completa o falla una operación.
- La terminal SSH no usa este canal: sigue en `/api/terminal` con su propia sesión, límites y autorización.

## Verificación manual

1. Iniciar sesión en el panel y comprobar el indicador «Tiempo real» en la cabecera.
2. Abrir Aprobaciones en dos pestañas; solicitar una operación en una y ver que aparece en la otra sin recargar.
3. Aprobar en la segunda pestaña y observar el cambio a «en cola / en ejecución / completada» y el aviso local.
4. Probar `wss://<host>/api/events` sin cookie (debe responder `401` en el upgrade), con `Origin` incorrecto (`403`) o con query string (`400`).
5. Si hay proxy inverso delante, habilitar upgrade de WebSocket y timeout de lectura mayor a 60 s; la instalación estándar sirve el frontend y `/api/events` en el mismo proceso HTTPS.
