# InfraOps MCP

Consulta la [guía de AWS y Azure](docs/guias/GUIA_NUBE.md) para configurar descubrimiento, importación y acciones sobre instancias con aprobación.

Root y Admin con alcance general pueden registrar cuentas desde **AWS y Azure → Añadir conexión**. El formulario guarda la conexión y sus credenciales cifradas con Prisma; `INFRAOPS_CLOUD_CONNECTIONS` queda como una alternativa de configuración por entorno.

Servidor MCP instalable por empresa para consultar servidores Linux y Windows y solicitar operaciones controladas sobre servicios. Incluye panel web, inicio de sesión SSO OIDC, cuentas locales solo para desarrollo/pruebas y API GraphQL.

El [manual de usuario](docs/guias/MANUAL_USUARIO.md) explica el acceso, el cambio de contraseña local, los servidores, las aprobaciones y los tokens MCP. La [guía de permisos](docs/guias/GUIA_PERMISOS.md) explica los roles, las excepciones por rol y por usuario, el alcance y las protecciones de los permisos críticos. La [guía de operaciones MCP](docs/guias/GUIA_MCP_OPERACIONES.md) reúne el catálogo de herramientas, permisos, límites y casos de uso.

El detalle de un servidor Linux con SSH ofrece una terminal web a Root y Admin con permiso `servers:terminal` y alcance sobre el host. Primero se confirma **Comprobar conexión** y luego se abre **Terminal del servidor**. La conexión usa las credenciales SSH y la huella verificadas del inventario; la apertura y el cierre se auditan sin guardar lo escrito ni la salida. El canal WebSocket comparte el origen y la sesión del panel. En desarrollo, Vite reenvía `/api/terminal` al backend; en producción, el proxy HTTPS debe permitir el upgrade de WebSocket.

El panel usa además el canal WebSocket `/api/events` para actualizarse en tiempo real (aprobaciones, trabajos, servidores, cloud, usuarios, configuración y auditoría) con sesión humana, reconexión automática y heartbeat. La cabecera muestra el indicador **Tiempo real**. Consulta la [guía de tiempo real](docs/guias/GUIA_TIEMPO_REAL.md) para el protocolo, los temas y la validación.

## Requisitos

Los comandos de esta guía se ejecutan en Bash, desde la raíz del proyecto.

- Para ejecutar desde terminales en Linux, usa Node.js 22.12+ en la rama 22 o Node.js 24+, y `pnpm` 9.15.9. Comprueba las versiones con `node --version` y `pnpm --version`.
- Para ejecutar el stack en contenedores, usa Docker Engine con el plugin Docker Compose. También puedes usar Compose solo para PostgreSQL.

Producción requiere un certificado TLS para el panel y el endpoint MCP. Para operar servicios Linux, prepara SSH y systemd, con permisos de `sudo -n systemctl` acotados a las operaciones autorizadas. Para consultar servidores Windows mediante WinRM, instala PowerShell 7 (`pwsh`) en el entorno Linux donde se ejecuta el backend y configura WinRM sobre HTTPS en el host remoto, en el puerto 5986.

## Desarrollo local desde terminales

El frontend y el backend se pueden ejecutar por separado sin TLS. Vite sirve el panel en `http://localhost:5173` y reenvía `/api`, `/auth`, `/mcp`, `/graphql`, `/healthz` y `/readyz` al backend HTTP en `http://127.0.0.1:3000`. Las sesiones locales usan cookies sin el atributo `Secure`; HSTS solo se envía cuando `PUBLIC_URL` usa HTTPS. No se requieren certificados ni configuración OIDC para iniciar sesión con una cuenta local.

Instala las dependencias desde la raíz:

```bash
pnpm install --frozen-lockfile
```

Copia el archivo de ejemplo a `.env` en la raíz:

```bash
if [ ! -e .env ]; then
  (umask 077; cp .env.example .env)
fi
```

Genera dos valores aleatorios con Node.js:

```bash
node -e "const {randomBytes}=require('node:crypto'); console.log('SESSION_SECRET='+randomBytes(32).toString('hex')); console.log('CREDENTIAL_ENCRYPTION_KEY='+randomBytes(32).toString('base64'))"
```

Reemplaza en `.env` los valores de `SESSION_SECRET` y `CREDENTIAL_ENCRYPTION_KEY` por los generados. Guarda esa clave de cifrado de forma segura y consérvala: los datos cifrados existentes no se podrán descifrar si cambia o se pierde. `.env.example` usa HTTP local, deja TLS y OIDC vacíos y habilita la autenticación local; cambia también `LOCAL_TEST_PASSWORD` por una clave propia.

Inicia solo PostgreSQL en Docker. Compose crea la base y el usuario `infraops`; no es necesario instalarlos ni crearlos en PostgreSQL del host:

```bash
docker compose --env-file compose.env up -d --wait postgres
```

Aplica las migraciones, carga los perfiles locales y arranca el frontend y el backend desde la raíz:

```bash
pnpm db:deploy
pnpm db:seed -- --create-only
pnpm dev
```

Abre [http://localhost:5173](http://localhost:5173). Los perfiles nuevos usan `LOCAL_TEST_PASSWORD` del entorno efectivo. Si cambias el puerto del backend, ajusta `PORT` e `INFRAOPS_BACKEND_URL`. Para cambiar el de Vite, ajusta `VITE_PORT` y actualiza `PUBLIC_URL` con el nuevo origen del frontend.

El backend y Prisma cargan `.env` desde la raíz. `INFRAOPS_ENV_FILE` acepta una ruta absoluta o relativa a esa raíz para seleccionar otro archivo. Las variables de proceso tienen precedencia. Vite lee su puerto y proxy del `.env` raíz o de la terminal. Usa `pnpm db:validate` para validar el esquema y `pnpm db:generate` para generar el cliente. `pnpm db:deploy` aplica migraciones existentes y `pnpm db:migrate` permite crear y aplicar migraciones en desarrollo.

El seed es explícito y solo admite desarrollo o pruebas con autenticación local. `--create-only` rellena perfiles ausentes. Al ejecutar `pnpm db:seed` sin esa opción, Prisma actualiza la contraseña de esos perfiles conservando nombre, rol, alcance y excepciones. Reiniciar el backend no vuelve a ejecutar el seed.

En el flujo separado, usa Ctrl+C en la terminal de `pnpm dev` y después detén PostgreSQL conservando el volumen:

```bash
docker compose --env-file compose.env stop postgres
```

`docker compose --env-file compose.env down -v` también elimina los volúmenes y borra permanentemente los datos locales de la base.

## Desarrollo local con Docker Compose

Docker Compose construye el backend y el frontend, inicia PostgreSQL, aplica las migraciones Prisma y ejecuta un job de seed que añade los perfiles ausentes. El entorno de Compose incluye Node.js, PostgreSQL y la generación del certificado.

Esta configuración es solo para desarrollo: PostgreSQL acepta conexiones sin contraseña y publica el puerto `5432` únicamente en `127.0.0.1`, para permitir la conexión del backend ejecutado en el host. La aplicación en Compose se conecta por su red privada.

Inicia la aplicación desde la raíz del proyecto:

```bash
docker compose --env-file compose.env up --build -d
docker compose --env-file compose.env ps -a
```

Abre [https://localhost:8444](https://localhost:8444). En el primer inicio un contenedor genera un certificado autofirmado para `localhost` y secretos de desarrollo en un volumen Docker privado. El navegador puede advertir que el certificado no es de confianza. El servicio `app` arranca con `INFRAOPS_INSTALLED=true` y `INFRAOPS_DATABASE_MODE=external` para entrar directo al panel con las cuentas locales sembradas y usar el PostgreSQL de Compose, sin mostrar el asistente de instalación; no uses `INFRAOPS_INSTALLED=true` en instalaciones que deban configurarse con el asistente.

Las cuentas locales sembradas son `root@infraops.test`, `admin@infraops.test`, `operator@infraops.test` y `reader@infraops.test`; todas usan la misma contraseña generada para esta instalación. Para verla:

```bash
docker compose --env-file compose.env exec app cat /run/infraops-runtime/local-test-password
```

Para cambiar el puerto publicado, establece `INFRAOPS_PORT` antes de iniciar Compose, por ejemplo si otro proceso ya usa el puerto predeterminado:

```bash
export INFRAOPS_PORT=18443
docker compose --env-file compose.env up --build -d
```

En ese caso abre `https://localhost:18443`. El puerto de PostgreSQL permanece limitado a loopback.

Detén la aplicación con `docker compose --env-file compose.env down`. Los datos de PostgreSQL, el certificado y los secretos de desarrollo permanecen en volúmenes nombrados y se reutilizan en el siguiente `up`. Para borrar también esos datos y volver a generar los secretos, ejecuta `docker compose --env-file compose.env down -v`; esto elimina permanentemente la base de datos local. El archivo de entorno Compose está vacío y evita cargar accidentalmente las variables del `.env` de la raíz.

## Producción

Configura `NODE_ENV=production`, `LOCAL_AUTH_ENABLED=false`, `DATABASE_URL`, `SESSION_SECRET`, `CREDENTIAL_ENCRYPTION_KEY`, `TLS_CERT_FILE`, `TLS_KEY_FILE` y las tres variables del cliente OIDC. Define `PORT` para la escucha y `PUBLIC_URL` con el origen HTTPS que usarán el navegador y los clientes MCP. El arranque falla si falta el certificado, una clave o la configuración OIDC.

Configura los grupos OIDC `infraops-root`, `infraops-admin` e `infraops-operator`, o cambia los nombres con las variables `OIDC_*_GROUP`. Las personas que no estén en esos grupos reciben el rol `reader`. `BOOTSTRAP_ADMIN_EMAILS` puede asignar `root` a correos administrativos iniciales.

El proveedor OIDC debe publicar su configuración de descubrimiento y las claves públicas de firma en el endpoint JWKS. InfraOps usa HTTPS para consultar ambos endpoints y valida PKCE, `state`, `nonce` y la firma del token de identidad.

Con PostgreSQL y el entorno de producción configurados, instala las dependencias, compila y aplica las migraciones antes de iniciar la versión nueva:

```bash
pnpm install --frozen-lockfile
pnpm build
pnpm db:deploy
pnpm start
```

El servidor termina TLS en su propio listener HTTPS. Usa un certificado emitido para el nombre DNS de la instalación. Si se ejecuta detrás de un proxy, conserva HTTPS desde el cliente hasta el servicio o adapta la terminación TLS con una configuración de proxy confiable antes del despliegue.

En producción solo se admiten identidades OIDC. Las sesiones y tokens MCP asociados a usuarios locales se rechazan incluso si se emitieron antes de cambiar el entorno.

## Rutas del panel

El panel se sirve desde la misma instalación HTTPS que GraphQL y MCP. Tiene enlaces directos a `/login`, `/`, `/servidores`, `/servidores/:id`, `/aprobaciones`, `/usuarios`, `/auditoria` y `/acceso-mcp`. React Router utiliza un solo árbol. La rama de servidores conserva el inventario al navegar entre lista y detalle, y el inicio de sesión vuelve a un destino interno válido con su consulta y fragmento. El panel distingue la falta de sesión, el acceso denegado y los errores de disponibilidad. Las consultas que fallan por disponibilidad pueden reintentarse.

## Comprobaciones de disponibilidad

`GET /healthz` conserva la comprobación de liveness y responde `{ "status": "ok" }`. `GET /readyz` comprueba la conexión a PostgreSQL y responde `{ "status": "ready" }` con HTTP 200 o `{ "status": "not_ready" }` con HTTP 503; no devuelve detalles de conexión. En **Acceso MCP**, el estado se consulta al abrir la página, se actualiza cada 30 segundos y puede revisarse manualmente.

## API GraphQL

Las consultas y mutaciones de inventario, políticas, acciones, auditoría y tokens se sirven en `POST /graphql`, con la cookie de sesión del panel y el origen configurado. Bajo HTTPS la cookie usa el atributo `Secure`. Los tokens personales autorizan solicitudes a `/mcp`.

Ejemplo de consulta:

```graphql
query {
  servers {
    id
    name
    host
    os
    connector
    port
    credentialConfigured
  }
}
```

Las credenciales remotas solo aparecen en el formulario de alta o edición. Prisma almacena su texto cifrado con AES-256-GCM. El formulario SSH exige verificar la huella SHA-256 del host; el conector rechaza huellas diferentes. El formulario WinRM fija el puerto 5986 y conecta con `Invoke-Command -UseSSL`, respetando la validación normal del certificado del host.

En la página de un servidor registrado, **Comprobar conexión** verifica la huella SSH y ejecuta solo `hostname`, o ejecuta una comprobación mínima por WinRM sobre TLS. La consulta `checkServerConnection(serverId: ID!) { connected message }` exige los permisos `servers:read` y `servers:connect`, aplica el alcance del usuario y registra en auditoría si la conexión se confirmó.

El permiso `servers:read` controla el inventario. `servers:health`, `services:read` y `servers:connect` permiten ajustar las capacidades del host mediante excepciones. El alcance `null` permite consultar todos los servidores con los permisos del usuario. Una lista vacía no autoriza ningún host. El registro de servidores requiere `servers:write` y alcance general.

## MCP

### OpenCode

La configuración usa OpenCode V1 y se verificó con la versión 1.19.4. Desde **Acceso MCP**, crea un token llamado `OpenCode`. Para consultas, usa una cuenta de lectura limitada a los servidores requeridos. Copia únicamente el certificado público de Compose:

```bash
mkdir -p .local
docker compose --env-file compose.env cp app:/run/infraops-runtime/server.crt .local/infraops-compose.crt
```

En Bash, ejecuta este bloque desde la raíz del proyecto. El token se lee sin mostrarlo y su variable solo existe dentro del bloque:

```bash
(
  set -e
  set +x
  export INFRAOPS_MCP_URL="https://localhost:${INFRAOPS_PORT:-8444}/mcp"
  export NODE_EXTRA_CA_CERTS="$PWD/.local/infraops-compose.crt"
  read -rs -p 'Token personal de InfraOps: ' INFRAOPS_MCP_TOKEN
  printf '\n'
  if [[ ! $INFRAOPS_MCP_TOKEN =~ ^io_[A-Za-z0-9_-]{43}$ ]]; then
    printf '%s\n' 'El token no tiene el formato esperado.' >&2
    exit 1
  fi
  export INFRAOPS_MCP_TOKEN
  opencode mcp list
)
```

Busca `infraops` como conectado. Para usar las herramientas de InfraOps en OpenCode, repite el bloque y sustituye la última línea por `opencode`. Si Compose usa otro puerto, coloca su URL en `INFRAOPS_MCP_URL` o exporta el mismo `INFRAOPS_PORT` con el que arrancaste. Para una instalación con HTTPS en el puerto estándar 443, usa una URL como `https://infraops.example.com/mcp`. Con un certificado que el sistema ya reconoce, omite la línea de `NODE_EXTRA_CA_CERTS`. Para rotar el token, crea uno nuevo, verifica la conexión y revoca el anterior en el panel. Consulta la [configuración de MCP de OpenCode V1](https://opencode.ai/v1/docs/mcp-servers/).

Endpoint: `https://<nombre-de-la-instalación>/mcp`. En el panel, crea un token MCP personal y configúralo como bearer token del cliente MCP. Los tokens se almacenan con hash SHA-256 y solo se muestran al crearlos.

Herramientas disponibles:

- `servers.list`: servidores dentro del alcance del usuario.
- `servers.health`: sistema, tiempo activo, CPU, memoria y disco.
- `services.list`: servicios del host.
- `services.request_action`: crea una solicitud pendiente para iniciar, detener o reiniciar un servicio.
- `operations.catalog`, `operations.list` y `operations.request`: catálogo y solicitudes de operaciones controladas con parámetros validados, plan preflight, timeout por operación, cola persistente con worker y reintentos acotados ante interrupciones, cancelación segura de solicitudes pendientes o en cola, reintento manual seguro de operaciones fallidas creando una nueva solicitud, ventanas de mantenimiento, congelamientos y break-glass auditado para Root, y aprobación posterior (las ventanas se administran también desde **Configuración → Ventanas de operación** en el panel; la página **Trabajos** muestra el historial, intentos, estado de cola y detalle de cada operación). (servicios, procesos (terminación crítica por PID), firewall (crear/activar/modificar/eliminar con snapshot, perfiles con acciones por defecto y logging, y categoría de perfil de red), tareas programadas (crear/actualizar/eliminar con snapshot XML, habilitar/deshabilitar y ejecución no reversible), Windows Update (instalación controlada por KB o por categoría canónica con cumplimiento e historial), ampliación de volumen con verificación de tamaño, certificados PFX con huella validada, bindings IIS y modo de inicio de AppPools, reinicio/apagado controlado programado con aviso y cancelación en rollback, valores allowlisted de Registro de Windows con snapshot y rollback, grupos locales permitidos, cuentas locales (crear, cambiar contraseña con cifrado en reposo y campo password en el formulario, actualizar descripción y eliminar), RDP e IIS (sitios y pools, incluido reciclaje no reversible) en Windows Server; parámetros `sysctl` en allowlist, habilitar/deshabilitar y start/stop/restart/reload de unidades systemd en Linux). Desde el detalle de servidor del panel se puede seleccionar una operación compatible y completar un formulario generado desde `paramsSchema` del catálogo; toda solicitud exige justificación y ticket/referencia obligatorios para la aprobación.
- `actions.list`: consulta solicitudes visibles para el usuario.
- `servers.list_files` y `servers.download_file`: listan y descargan archivos regulares directamente bajo `/var/www/infraops-demo`, dentro del alcance de la cuenta. Las descargas se entregan como Base64, con un máximo de 1 MiB por archivo y 100 entradas por listado.
- `servers.write_file` y `servers.deploy`: escriben únicamente `/var/www/infraops-demo/index.html`, con contenido UTF-8 de hasta 1 MiB. El despliegue exige un documento HTML completo y reemplaza el archivo de forma atómica; la cuenta SSH debe tener permisos de escritura en la raíz y el servidor SFTP debe admitir `posix-rename@openssh.com`. Estas herramientas no cambian la configuración de nginx ni ejecutan comandos con el contenido. nginx sí sirve el HTML al navegador: despliega solo contenido revisado.
- `servers.run_command`: acepta solo identificadores de operación enumerados: `hostname`, `uptime`, `disk_usage`, `memory_usage`, `nginx_status`, `nginx_test`, `nginx_start`, `nginx_reload` y `nginx_restart`. No acepta shell ni argumentos libres. Requiere simultáneamente rol Root/Admin y `servers:exec`; `start`, `reload` y `restart` requieren que el usuario remoto tenga `sudo -n` permitido para la operación exacta. La salida remota y el tiempo están limitados a 64 KiB y 15 segundos.
- `servers.system_info`, `servers.listening_ports`, `servers.find_port`, `servers.list_processes`, `servers.disk_usage`, `servers.tail_log`, `servers.search_logs`, `servers.log_sources`, `servers.list_system_users`, `servers.network_info` y `servers.network_probe` (ping/DNS/TCP acotado con destino validado, sin escaneo masivo): diagnóstico de solo lectura por SSH y WinRM, limitado al alcance del usuario y al permiso `servers:diagnostics:read`. `servers.list_processes` limita a 100 procesos (25 por defecto); `servers.tail_log` lee hasta 200 líneas de un servicio systemd, un archivo de la allowlist de logs o un registro de eventos de Windows (`Application`, `System` o `Security`); `servers.search_logs` busca texto literal en esas fuentes.
- `servers.list_directory`, `servers.read_text`, `servers.search_files`, `servers.get_permissions`, `servers.list_shares` y `servers.disk_usage` con ruta: lectura acotada a las raíces permitidas (`fileRoots`) con permiso `servers:files:read`, sin `..`, sin enlaces simbólicos fuera de raíz, texto máximo 64 KiB y bloqueo de archivos sensibles por nombre.
- `servers.write_text_file`, `servers.copy_path`, `servers.move_path` y `servers.delete_path`: crean una solicitud pendiente de aprobación para escribir texto UTF-8 (máximo 32000 caracteres), copiar/mover dentro de la misma raíz permitida o eliminar archivos/carpetas (`recursive` para carpetas no vacías); requieren `servers:files:write`.
- `servers.create_folder`, `servers.create_shared_folder` y `servers.set_permissions`: crean una solicitud pendiente en **Aprobaciones** que otra persona debe aprobar; requieren `servers:files:write` o `servers:shares:manage` según la operación. `create_folder`, `write_text_file`, `copy_path`, `move_path` y `delete_path` usan `servers:files:write`; los cambios de recursos compartidos y permisos NTFS/ACL usan `servers:shares:manage`. Linux usa `chmod`/`chown` y Windows crea recursos SMB y ACL con `icacls`.
- `servers.windows_details`: consulta edición/versión/build, arquitectura, hardware, BIOS/UEFI, licenciamiento y discos físicos en Windows; en otros devuelve `supported=false`.
- `servers.windows_features`: consulta roles/features de Windows con estado y origen (`windows_feature` u `optional_feature`); en otros devuelve `supported=false`.
- `servers.windows_volumes`: consulta volúmenes lógicos de Windows con tamaño, espacio libre, porcentaje usado, salud y estado BitLocker cuando está disponible; en otros devuelve `supported=false`.
- `servers.windows_hotfixes`: consulta hotfixes instalados en Windows con KB, descripción, fecha e instalador (máximo 100, más recientes primero); en otros devuelve `supported=false`.
- `servers.windows_firewall_policy`: exporta perfiles de Windows Firewall y hasta 500 reglas con dirección, acción, perfil y estado; en otros devuelve `supported=false`.
- `servers.windows_vss`: consulta copias de sombra recientes y almacenamiento VSS (usado, asignado, máximo); en otros devuelve `supported=false`.
- `servers.windows_sessions`: lista sesiones locales activas (interactiva, RDP o en caché) con usuario, dominio, tipo, logon ID y hora de inicio (máximo 100); en otros devuelve `supported=false`.
- `servers.windows_network_profiles`: lista perfiles de conexión de red con interfaz, categoría (Private/Public/Domain) y conectividad IPv4/IPv6 (máximo 50); en otros devuelve `supported=false`.
- `servers.windows_local_users`: lista usuarios y grupos locales de Windows con SID, estado, descripción, último inicio, expiración de contraseña y miembros de grupos (máximo 200 usuarios y 50 grupos); en otros devuelve `supported=false`.
- `servers.windows_update_compliance`: actualizaciones pendientes con KB, título, categorías, severidad, reinicio y tamaño (máximo 100), historial reciente (máximo 20), `rebootRequired`, `truncated` y `lastSearchAt`; en no Windows devuelve `supported=false`.
- `servers.windows_disks`: discos físicos con salud, tipo de medio/bus, firmware y contadores SMART/reliability (temperatura, desgaste, horas encendido, errores); `smartAvailable=false` si no hay contadores. `servers.windows_disk_quotas`: cuotas NTFS por volumen/usuario (máximo 200). `servers.windows_certificates`: certificados de `LocalMachine\My`, `Root` y `CA` con huella, vigencia, días restantes y clave privada (máximo 200). En no Windows devuelven `supported=false`.
- `servers.windows_event_export`: exporta de forma acotada hasta 100 eventos (50 por defecto) de `Application`, `System` o `Security` con filtros de nivel/fecha en `jsonl` o `csv`, límite de 128 KiB y marca `truncated`; en no Windows devuelve `supported=false`. `servers.network_probe` incluye además `traceroute` controlado (máximo 15 saltos y 20 líneas).
- `servers.iis_inventory`: consulta sitios IIS, bindings, aplicaciones, directorio de logs y pools de aplicaciones con estado (solo Windows con IIS; en otros devuelve `supported=false`).
- `servers.list_certificates`, `servers.list_packages`, `servers.pending_updates`, `servers.list_firewall_rules`, `servers.list_scheduled_tasks`, `servers.reboot_required`, `servers.time_sync` y `servers.list_connections`: inventario de solo lectura con permiso `servers:inventory:read`.
- `audit.search`: consulta eventos de auditoría con filtros por tipo, actor, objetivo y fecha (permiso `audit:read`). `infra.overview`: resumen consolidado de servidores, solicitudes y nube según permisos efectivos.
- `cloud.instances`, `cloud.refresh`, `cloud.request_action` y `cloud.actions`: inventario y solicitudes de AWS/Azure según el alcance del usuario. Las decisiones se toman desde el panel. Consulta [GUIA_NUBE.md](docs/guias/GUIA_NUBE.md).

La migración `20261226010000_file_changes` añade `file_roots` a los servidores y la tabla `file_change_requests`; ejecuta `pnpm db:deploy` antes de arrancar esta versión. Las raíces permitidas se pueden configurar por servidor desde **Configuración → Carpetas permitidas** (o con `fileRoots` en `createServer`/`updateServer`); si se omite se usan las raíces por defecto.

Las herramientas de archivos y comandos están limitadas a SSH y al servidor dentro del alcance autorizado. Listar/descargar requiere `servers:read`; escribir/publicar requiere `servers:write`. Las herramientas de diagnóstico requieren `servers:diagnostics:read` y registran auditoría `server.diagnostic.operation`, `server.diagnostic.denied` o `server.diagnostic.failed` con operación, resultado y duración, sin guardar salidas ni secretos. Las operaciones de archivos registran `server.files.operation`, `server.files.denied` o `server.files.failed`; los cambios en archivos generan `file.change.requested`, `file.change.approved`/`rejected`/`succeeded`/`failed`. La auditoría nunca guarda contenido de archivos ni credenciales. Las transferencias verifican la huella del host, rechazan enlaces simbólicos y rutas fuera de la raíz permitida. La auditoría registra actor, rol, servidor, operación, resultado, duración y correlación, sin almacenar credenciales, tokens ni contenido transferido. Las denegaciones relevantes también se registran.

El conector usa únicamente las credenciales ya cifradas por InfraOps. Si el host exige `keyboard-interactive`, MFA o un desafío OTP, la operación se rechaza explícitamente; no se solicita ni almacena el código ni se cambia a un método de autenticación más débil. Una UX segura de pausa/continuación MFA queda pendiente. La persona que solicita un cambio de servicio no puede aprobar su propia solicitud.

## Organización del código

- `frontend/src` agrupa átomos, moléculas, organismos, plantillas, páginas y hooks de sesión y datos. Vite genera `frontend/dist`.
- `backend/src` contiene las rutas Express, controladores de autenticación, GraphQL y MCP, servicios, repositorio Prisma y conectores SSH y WinRM. `backend/dist/index.js` es el punto de entrada de la instalación.
- `backend/prisma` contiene el esquema y las migraciones de PostgreSQL. La migración de alcance preserva el significado de los valores `NULL`, las listas vacías y las listas con servidores existentes.
- `contracts/src` comparte los DTO públicos y las reglas de permisos y de retorno entre ambos paquetes.
- `pnpm-workspace.yaml` y `pnpm-lock.yaml` describen el espacio de trabajo desde la raíz.

El [catálogo de desarrollo](docs/reglas/REGLAS_DESARROLLO.md) describe los componentes, hooks, contratos y reglas de reutilización del panel.

Para añadir otro protocolo del sistema operativo, implementa `ServerConnector`. Para otro proveedor cloud, implementa `CloudInventoryProvider` y registra su adaptador. Reutiliza los servicios de autorización y los repositorios Prisma.

## Pruebas

`pnpm test` compila los paquetes y verifica el proxy HTTP de Vite, cookies de desarrollo sin `Secure`, rutas, sesiones, separación de MCP y GraphQL, alcance y aprobaciones. `pnpm lint` ejecuta ESLint sobre `backend/src`, `frontend/src` y `contracts/src` con las reglas esenciales de TypeScript y React; CI lo ejecuta antes de `typecheck` y `test`. Incluye un servidor SSH de prueba en loopback y un proveedor OIDC HTTPS local con descubrimiento, JWKS e intercambio de códigos. OpenSSL genera certificados efímeros. Si OpenSSL no está en el `PATH`, indica su ejecutable en `OPENSSL_BIN`. Las opciones `OPENCODE_BIN` y `BROWSER_BIN` aceptan las rutas a los ejecutables de OpenCode y Chromium o Edge para incluir esas pruebas.

Para repetir las comprobaciones adicionales de migración y React sin navegador, ejecuta desde la raíz con un usuario de Linux sin privilegios de root:

```bash
(
  set -e
  fixture_dir="$(mktemp -d)"
  trap 'rm -rf -- "$fixture_dir"' EXIT
  printf '%s\n' '{"name":"infraops-fixtures","private":true}' > "$fixture_dir/package.json"
  pnpm --dir "$fixture_dir" add embedded-postgres@19.0.0-beta.20 happy-dom@21.0.4
  pnpm build
  node backend/test/fixtures/postgres.mjs "$fixture_dir"
  node backend/test/fixtures/react-guard.mjs "$fixture_dir"
)
```

El runner de PostgreSQL crea su propio clúster en loopback y descarta sus bases de prueba al terminar. Verifica despliegue desde cero, actualización con alcances anteriores y carreras de aprobación con un conector simulado. El runner de React usa Happy DOM con respuestas controladas para comprobar retorno, acceso denegado, reintento, enlaces, historial y cancelación al cambiar de host.

Para verificar la instalación con servicios reales, aplica las migraciones en PostgreSQL y prueba OIDC con el proveedor de la instalación. Registra hosts de prueba SSH y WinRM para verificar las credenciales, huella o certificado y la cuenta remota.

## CI y promoción de ramas

GitHub Actions ejecuta `pnpm install --frozen-lockfile`, `pnpm lint`, `pnpm typecheck` y `pnpm test` en pull requests hacia `develop` o `main`, y en pushes a ambas ramas. La promoción solo se inicia tras el éxito del job `CI / verify` para un push a `develop`: crea o reutiliza un pull request de `develop` a `main` y solicita squash auto-merge. No despliega la aplicación.

Antes de habilitar la promoción en GitHub, activa **Allow auto-merge** y **Allow squash merging**, permite a GitHub Actions crear pull requests y protege `main` exigiendo el status check `CI / verify` para la fusión. Configura también la regla para impedir que una fusión sin el check requerido pueda omitir esa protección. Sin estas opciones el workflow informa el error o, si no hay una regla de protección, GitHub podría fusionar el PR sin esperar un check requerido. La configuración de Settings y las reglas de ramas deben hacerse en el repositorio remoto; no se modifican desde este workspace.
