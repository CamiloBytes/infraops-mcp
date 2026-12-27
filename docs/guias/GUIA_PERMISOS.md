# Guía de permisos de InfraOps MCP

InfraOps decide qué puede hacer cada persona con dos controles independientes que se combinan:

- **Permisos**: qué acciones y pantallas puede usar (por ejemplo, `servers:read`, `actions:approve` o `permissions:manage`).
- **Alcance**: sobre qué servidores o instancias cloud puede usar esos permisos. Se guarda en `allowedServerIds`: `null` significa todos los recursos y `[]` ninguno.

Los permisos se resuelven en tres niveles: **excepción del usuario → permiso del rol → valor por defecto del rol**. El backend siempre vuelve a comprobar el permiso efectivo en cada operación; el panel solo oculta o muestra controles según el mismo cálculo. Para el uso diario del panel y de los tokens MCP, consulta también el [manual de usuario](MANUAL_USUARIO.md).

## Cómo se resuelve un permiso

Para un permiso concreto se busca en este orden y se usa el primer valor definido:

1. **Excepción del usuario** (`permission_overrides`): permite o deniega ese permiso solo a esa persona.
2. **Excepción del rol** (`role_permissions`): permite o deniega ese permiso a todas las personas con ese rol, salvo quienes tengan una excepción propia.
3. **Valor por defecto del rol**: el que viene de fábrica en `@infraops/contracts`.

Además, `servers:read` actúa como permiso base de `servers:health`, `services:read` y `servers:connect`: si un nivel no define el permiso derivado de forma explícita, hereda el valor de `servers:read` de ese mismo nivel.

| Rol | Excepción de rol | Excepción de usuario | Permiso consultado | Resultado |
| --- | --- | --- | --- | --- |
| Reader | — | — | `audit:read` | Denegado (valor por defecto) |
| Reader | `audit:read: true` | — | `audit:read` | Permitido (rol) |
| Reader | `audit:read: true` | `audit:read: false` | `audit:read` | Denegado (usuario) |
| Admin | `servers:read: false` | — | `services:read` | Denegado (derivado de `servers:read` del rol) |
| Admin | `servers:read: false` | `servers:read: true` | `services:read` | Permitido (derivado de la excepción de usuario) |
| Admin | `servers:read: false`, `servers:connect: true` | — | `servers:connect` | Permitido (valor explícito del rol) |

La misma función (`hasPermission` en `contracts/src/index.ts`) alimenta el `can` del frontend y del backend, así que ambos llegan a la misma conclusión.

## Permisos disponibles y valores por defecto

| Permiso | Qué permite | Root | Admin | Operador | Lector |
| --- | --- | --- | --- | --- | --- |
| `servers:read` | Ver el inventario y el detalle de servidores; listar y descargar archivos por MCP. Base de salud, servicios y conexión. | Sí | Sí | Sí | Sí |
| `servers:write` | Registrar servidores (con alcance general), editarlos y eliminarlos; escribir o publicar `index.html` por MCP. | Sí | Sí | — | — |
| `servers:health` | Consultar la salud del servidor (CPU, memoria, disco y tiempo activo). | Sí | Sí | Sí | Sí |
| `servers:exec` | Ejecutar `servers.run_command` por MCP (comandos enumerados de diagnóstico y nginx). Requiere además rol Root o Admin. | Sí | Sí | — | — |
| `servers:terminal` | Abrir la terminal SSH web. Requiere además rol Root o Admin, `servers:read`, `servers:connect` y alcance. No está disponible por MCP. | Sí | Sí | — | — |
| `servers:connect` | Comprobar la conexión con el servidor. | Sí | Sí | Sí | Sí |
| `servers:diagnostics:read` | Consultar por MCP el diagnóstico de solo lectura: información del sistema, puertos en escucha, proceso por puerto, procesos, discos, logs permitidos (`tail_log`, `search_logs`, `log_sources`), usuarios del sistema y red. | Sí | Sí | Sí | — |
| `servers:files:read` | Explorar archivos y carpetas por MCP dentro de las raíces permitidas (`list_directory`, `read_text`, `search_files`, `get_permissions`, `list_shares`, `disk_usage` con `path`). | Sí | Sí | Sí | — |
| `servers:files:write` | Solicitar la creación de carpetas en raíces permitidas (`create_folder`). Cada solicitud requiere aprobación de otra persona con este permiso. | Sí | Sí | — | — |
| `servers:shares:manage` | Solicitar carpetas compartidas y cambios de permisos (`create_shared_folder`, `set_permissions`). Cada solicitud requiere aprobación de otra persona con este permiso. | Sí | Sí | — | — |
| `servers:inventory:read` | Consultar inventario de seguridad y cumplimiento por MCP: certificados, paquetes y actualizaciones pendientes, reglas de firewall, tareas programadas, reinicio pendiente, sincronización horaria y conexiones activas. | Sí | Sí | Sí | — |
| `services:read` | Listar los servicios del servidor (estado, arranque y PID cuando está disponible). | Sí | Sí | Sí | Sí |
| `users:read` | Abrir **Usuarios y roles** y consultar usuarios. | Sí | Sí | — | — |
| `users:write` | Cambiar el rol y el alcance de usuarios desde **Usuarios y roles**. | Sí | Sí | — | — |
| `actions:request` | Solicitar cambios de servicio y operaciones controladas del catálogo (servicios, firewall, tareas programadas, grupos locales, `sysctl`, systemd). | Sí | Sí | Sí | — |
| `actions:approve` | Ver todas las solicitudes del alcance y aprobar o rechazar las de otra persona, incluidas las operaciones controladas. | Sí | Sí | — | — |
| `audit:read` | Abrir **Auditoría** y consultar eventos. | Sí | Sí | — | — |
| `cloud:read` | Abrir **AWS y Azure**, ver instancias importadas y solicitudes cloud visibles; herramientas MCP `cloud.instances`, `cloud.refresh` y `cloud.actions`. | Sí | Sí | Sí | Sí |
| `cloud:discover` | Descubrir instancias y listar conexiones cloud. Requiere alcance general. | Sí | Sí | — | — |
| `cloud:import` | Importar instancias descubiertas. Requiere además `cloud:discover` y alcance general. | Sí | Sí | — | — |
| `cloud:request` | Solicitar encender, apagar o reiniciar una instancia (`cloud.request_action` por MCP). | Sí | Sí | Sí | — |
| `cloud:approve` | Aprobar, rechazar o conciliar solicitudes cloud de otra persona. | Sí | Sí | — | — |
| `cloud:configure` | Añadir conexiones cloud desde el panel. Requiere además `cloud:discover` y alcance general. | Sí | Sí | — | — |
| `settings:manage` | **Configuración → Certificados**: ver y reemplazar el certificado TLS. Permiso crítico. | Sí | Sí | — | — |
| `permissions:manage` | **Configuración → Roles y permisos** y **Configuración → Permisos por usuario**; API de gestión de permisos. Permiso crítico. | Sí | Sí | — | — |

Notas:

- **Root** parte del comodín `*`: tiene todos los permisos, incluidos los que se agreguen en el futuro.
- **Admin** trae los 25 permisos por defecto, también los críticos, `servers:diagnostics:read`, `servers:files:read`, `servers:files:write`, `servers:shares:manage`, `servers:inventory:read` y `cloud:configure`.
- **Operador** parte de los permisos de consulta y conexión más `servers:diagnostics:read`, `servers:files:read`, `servers:inventory:read`, `actions:request`, `cloud:read` y `cloud:request`. No puede escribir archivos ni compartidos sin excepción.
- **Lector** solo consulta: inventario, salud, servicios, conexión e instancias cloud; no incluye diagnóstico, archivos ni inventario ampliado por defecto.
- Los permisos de lectura ampliados se pueden conceder a un Lector con una excepción de usuario o de rol; también se pueden retirar a un Operador o Admin.
- `servers.tail_log` solo lee servicios systemd, archivos de log de la lista permitida o registros de eventos de Windows (`Application`, `System` y `Security`), nunca rutas arbitrarias.
- Las operaciones de archivos se limitan a las raíces permitidas del servidor (`fileRoots`, configurable por un admin; por defecto `/var/www`, `/srv`, `/opt` y `/etc/nginx` en Linux; `C:\inetpub` y `C:\Shares` en Windows). `servers.read_text` bloquea archivos sensibles como `.env`, llaves privadas y almacenes de credenciales.
- Las solicitudes de `create_folder`, `create_shared_folder` y `set_permissions` quedan pendientes en **Aprobaciones** y las ejecuta otra persona con el permiso correspondiente; el solicitante no puede aprobar su propia solicitud.
- La terminal SSH y `servers.run_command` exigen **rol Root o Admin** además del permiso. Dar `servers:terminal` o `servers:exec` a un Operador no habilita esas operaciones.
- Aprobar una solicitud, de servicio, operación controlada o cloud, exige ser una persona distinta de quien la solicitó, aunque se tenga `actions:approve` o `cloud:approve`.
- **Roles para solicitar operaciones controladas:** el solicitante habitual es **Operator** (tiene `actions:request` y requiere alcance sobre el servidor); **Admin** también puede solicitar y suele actuar como aprobador de solicitudes de Operator; **Root** puede solicitar solo para emergencias o break-glass, no como operación diaria; **Reader** no puede solicitar ni aprobar. Un **Admin** o **Root** que solicite no puede aprobar su propia solicitud y necesita a otra persona con `actions:approve` y alcance sobre el servidor. Los tokens MCP heredan rol y alcance de su dueño: pueden solicitar si la cuenta tiene `actions:request`, pero la aprobación no se expone por MCP y se realiza desde el panel o REST con `actions:approve`.
- Toda operación controlada exige **justificación y ticket obligatorios**. Para reinicios y cambios de mayor impacto se recomienda que el aprobador sea **Admin o Root** distinto del solicitante y con alcance explícito sobre el servidor.

## Permisos por pantalla

| Pantalla o acción | Permiso efectivo necesario |
| --- | --- |
| **Resumen** | Ninguno propio; muestra el inventario si hay `servers:read` y las solicitudes visibles. |
| **Servidores** y detalle | `servers:read`. Alta, edición o eliminación: `servers:write` (el alta exige alcance general). Salud: `servers:health`. Servicios: `services:read`. Comprobar conexión: `servers:connect`. Solicitar cambio u operación controlada: `actions:request`. Terminal: `servers:terminal` y rol Root/Admin. |
| **Aprobaciones** | Se abre sin permiso propio, pero muestra solo las solicitudes propias y del alcance. Con `actions:approve` ve todas las del alcance y puede decidir las ajenas (servicios, archivos/permisos y operaciones controladas). La sección cloud requiere `cloud:read`; decidir o conciliar requiere `cloud:approve`. |
| **AWS y Azure** | `cloud:read`. Descubrir e importar: `cloud:discover` y `cloud:import` con alcance general. Añadir conexión: `cloud:configure` y `cloud:discover` con alcance general. Solicitar acción: `cloud:request`. |
| **Usuarios y roles** | `users:read` para entrar; `users:write` para guardar rol y alcance. Asignar Root, editar políticas de Root y editar el campo JSON de excepciones requiere Root. |
| **Auditoría** | `audit:read`. |
| **Acceso MCP** | Gestionar los tokens personales propios no requiere un permiso especial; cada herramienta MCP usa los permisos efectivos de la persona dueña del token. |
| **Configuración → Certificados** | `settings:manage`. |
| **Configuración → Roles y permisos** y **Configuración → Permisos por usuario** | `permissions:manage`. Además, para entrar a **Configuración** desde el menú se necesita `settings:manage`; conviene mantener ambos permisos críticos juntos en quien administre permisos. |

Si falta el permiso de una ruta, el menú no muestra la opción y abrir la URL directamente muestra **Acceso denegado** (o el backend responde `403`). En GraphQL el error es `FORBIDDEN` y en MCP la herramienta devuelve un error saneado.

## Alcance sobre servidores e instancias

El alcance es independiente de los permisos y se aplica siempre, incluidos los tokens MCP:

- **Todos los servidores** (`allowedServerIds: null`): el usuario puede operar cualquier servidor o instancia cloud, siempre que tenga el permiso correspondiente.
- **Lista concreta**: solo puede ver y operar esos identificadores. Los servidores e instancias fuera de la lista no aparecen y las operaciones responden sin acceso.
- **Lista vacía**: no tiene acceso a ningún recurso.

Algunas operaciones exigen además **alcance general**: registrar servidores, descubrir o importar instancias cloud y añadir conexiones cloud. En **Aprobaciones**, quien no tiene `actions:approve` solo ve sus propias solicitudes; quien sí lo tiene ve las del alcance y puede revisar las ajenas.

En **Usuarios y roles**, un Admin con `users:write` y alcance restringido solo puede administrar usuarios y asignar alcances dentro de su propio alcance; no puede tocar usuarios con alcance general ni modificar excepciones (eso queda para Root).

## Configurar permisos por rol

La matriz por rol se edita en **Configuración → Roles y permisos** y requiere `permissions:manage` (y `settings:manage` para ver Configuración en el menú).

1. Entra con una cuenta autorizada y abre **Configuración → Roles y permisos**.
2. Localiza la fila del permiso y la columna del rol (Root, Administrador, Operador o Lector).
3. Marca o desmarca la casilla. El cambio se guarda al momento y aplica a todas las personas con ese rol que no tengan una excepción propia.
4. La etiqueta **rol** junto a la casilla indica que ese valor difiere del predeterminado del rol. Si vuelves a dejar el valor por defecto, la excepción de rol se elimina automáticamente.

Las excepciones de rol se guardan en la tabla `role_permissions` y cada cambio queda auditado como `role.permission.updated` con el rol, el permiso y si se concedió o retiró.

## Configurar permisos por usuario

La vista **Configuración → Permisos por usuario** también requiere `permissions:manage`. Muestra una fila por usuario con el rol, el alcance y una casilla por permiso con su valor efectivo:

- **Sin borde de color**: el permiso se hereda del rol.
- **Borde azul**: excepción del usuario que permite el permiso.
- **Borde rojo**: excepción del usuario que deniega el permiso.

Para cambiar un permiso:

1. Marca o desmarca la casilla. Si el nuevo valor coincide con el permiso efectivo del rol, la excepción se elimina y el permiso vuelve a heredarse.
2. Si una casilla tiene excepción, pulsa **×** para restablecerla al valor del rol.

Las excepciones se guardan en `permission_overrides` del usuario y cada cambio queda auditado como `user.permission.updated`.

### Excepciones desde Usuarios y roles

Root también puede editar las excepciones de una persona en **Usuarios y roles**, dentro de **Excepciones de permisos**, como un objeto JSON de permisos booleanos. Por ejemplo:

```json
{"actions:request": false, "audit:read": true}
```

Ese editor exige `users:write` y rol Root para ver o guardar excepciones. Las políticas de Root, la asignación del rol Root y las excepciones solo las cambia Root. En usuarios OIDC, el rol se recalcula desde los grupos corporativos en el siguiente inicio de sesión SSO; las excepciones guardadas se conservan (consulta la sección de acceso del [manual de usuario](MANUAL_USUARIO.md)).

## Protecciones de los permisos críticos

Los permisos críticos son `settings:manage` y `permissions:manage`. El backend impide:

- Quitar un permiso crítico al rol Root.
- Quitar un permiso crítico a tu propio rol desde **Roles y permisos**.
- Quitar un permiso crítico a ti mismo desde **Permisos por usuario**.
- Que una persona que no sea Root modifique los permisos de un usuario Root.
- Que una persona con alcance restringido modifique permisos de usuarios con alcance general.

Los cambios no válidos responden `403` con un mensaje claro; un permiso o rol desconocido responde `400`. Las operaciones de escritura tienen límite de frecuencia: 40 cambios cada 15 minutos para roles y 20 cada 15 minutos para permisos de usuario.

## Qué ocurre al cambiar un permiso

- El cambio se guarda en PostgreSQL y se aplica de inmediato en el backend, sin reiniciar: la caché de excepciones de rol se actualiza al guardar y al arrancar se recarga desde la base de datos.
- Las siguientes peticiones del panel, GraphQL, REST y las herramientas MCP ya usan el permiso efectivo nuevo. Los tokens MCP no guardan permisos propios: aplican los de su dueño en cada llamada.
- El menú y los botones del panel se recalculan con la sesión cargada; si un cambio afecta a tu propia cuenta, recarga la página o inicia sesión de nuevo para ver el menú actualizado.
- Los cambios de rol afectan a todos los usuarios de ese rol salvo quienes tengan una excepción de usuario para ese permiso.

## Ejemplos prácticos

- **Dar auditoría a un operador concreto**: **Permisos por usuario** → marca `audit:read` en su fila. Si más adelante el rol Operador recibe `audit:read`, la excepción del usuario sigue mandando; usa **×** para volver a heredar.
- **Quitar las solicitudes de cambio a un lector**: **Permisos por usuario** → desmarca `actions:request` en su fila. Queda una excepción denegada.
- **Dar auditoría a todos los operadores**: **Roles y permisos** → columna Operador → marca `audit:read`. Aplica a todo el rol salvo excepciones individuales.
- **Limitar el alcance de una persona**: **Usuarios y roles** → desmarca **Todos los servidores**, selecciona los servidores o instancias concretas y pulsa **Guardar**. Los permisos no cambian; solo se restringe sobre qué recursos se aplican.
- **Evitar que alguien apruebe sus propias solicitudes**: no es configurable; el backend siempre exige que apruebe otra persona con `actions:approve` o `cloud:approve`.

## Problemas frecuentes

| Situación | Causa probable | Qué hacer |
| --- | --- | --- |
| `403 No tienes el permiso "…" para esta acción` | El permiso efectivo es falso en la capa de usuario, rol o defecto. | Revisa **Permisos por usuario** y **Roles y permisos**; si el permiso es crítico y es tu propio rol o usuario, pide a otra persona autorizada que lo restaure. |
| La opción no aparece en el menú | Falta el permiso de la ruta o, en Configuración, `settings:manage`. | Revisa el permiso efectivo y recarga la sesión. |
| `No tienes acceso a este servidor` o la instancia no aparece | Es un problema de alcance, no de permiso. | Revisa **Todos los servidores** o la lista de recursos asignados en **Usuarios y roles**. |
| No puedo aprobar mi propia solicitud | La aprobación exige otra persona. | Pide la revisión a alguien con `actions:approve` o `cloud:approve` y alcance sobre el recurso. |
| No puedo marcar o desmarcar una casilla de permiso crítico | Es una protección del sistema. | Debe hacerlo Root u otra persona autorizada desde otra cuenta. |
| Una herramienta MCP responde con error de permiso | El token usa los permisos y el alcance efectivos de su dueño. | Ajusta los permisos o el alcance del dueño del token, o emite un token para otra cuenta autorizada. |
| El rol OIDC cambió tras iniciar sesión | El proveedor SSO recalcula el rol desde los grupos corporativos. | Ajusta los grupos en el proveedor o usa excepciones de usuario; consulta el [manual de usuario](MANUAL_USUARIO.md). |

## Referencia técnica

- **Contratos**: `contracts/src/index.ts` define `allPermissions`, `criticalPermissions`, `defaultRolePermissions`, `hasPermission` y `defaultPermissionFor`.
- **Backend**: `backend/src/services/authorization-service.ts` (`can`, `canAccessServer`, caché de roles), `backend/src/middleware/permission.ts` (`requirePermission`), `backend/src/controllers/settings-controller.ts` (`GET/POST /api/settings/roles` y `GET/POST /api/settings/permissions`), `backend/src/services/authentication-service.ts` (`updateUserPolicy`), `backend/src/start.ts` (carga inicial de excepciones de rol).
- **Frontend**: `frontend/src/permissions.ts` (`can`), `frontend/src/pages/RolePermissionsPage.tsx`, `frontend/src/pages/PermissionsPage.tsx`, `frontend/src/routes/settings.tsx`, `frontend/src/routes/Router.tsx` y `frontend/src/pages/Dashboard.tsx`.
- **Persistencia**: `role_permissions` y `users.permission_overrides` en `backend/prisma/schema.prisma`.
- **Auditoría**: eventos `role.permission.updated`, `user.permission.updated` y `user.policy.updated`.
- **Pruebas**: `backend/test/role-permissions.test.mjs` y `backend/test/settings-roles.test.mjs`.
