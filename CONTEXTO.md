# Contexto del proyecto

## Avance — Terminal web SSH

- Se añadió una terminal interactiva para servidores Linux registrados: WebSocket con sesión humana y origen validado, SSH con huella verificada, permiso específico, límites de sesión y auditoría sin contenido. La vista del servidor habilita su apertura tras confirmar la conexión.
- La compilación completa y la prueba del canal simulado pasaron. El usuario pidió no continuar probando; queda pendiente la revisión visual y la conexión con un host real.
- Plan: `PLAN_TERMINAL_WEB.md`. No se registraron datos sensibles.

## Avance — 2026-12-06 — Corrección de Git

- Se detectó un repositorio Git sin commits en la raíz y otro repositorio vacío dentro de `main/`. El remoto configurado en el anidado no tiene ramas publicadas.
- Se retiró `main/` después de conservar su configuración Git vacía en `.local/`. La raíz usa la rama `main` y el remoto anterior. Se creó el primer commit local con entorno, certificados, dependencias y compilación excluidos.
- Plan: `PLAN_GIT.md`. No se registraron datos sensibles.

## Avance — 2026-12-06 — Tipografía y distribución de actividad

- Se reforzó la escala tipográfica del panel para distinguir encabezados, textos de ayuda, etiquetas y cifras mediante Inter variable, pesos y tamaños consistentes.
- Se fijó el tamaño del gráfico circular de distribución y se separó su leyenda en una cuadrícula adaptable para evitar superposiciones.
- Compilación correcta y revisión visual con datos simulados en anchos de 1265 y 1920 px. Vite mantiene el aviso de tamaño del paquete principal.
- Plan: `PLAN_TIPOGRAFIA_FRONTEND.md`. No se registraron datos sensibles.

## Avance — 2026-12-06 — Rediseño visual del panel

- Se corrigió el diálogo nativo para centrarlo en la ventana, limitar su altura, desplazar el contenido y mantener visibles el encabezado y las acciones.
- El resumen usa cuadrículas explícitas para métricas y gráficas. Inventario, detalle de servidor, nube, usuarios, auditoría y acceso MCP recibieron jerarquía tipográfica, paneles, tablas y estados visuales adaptables.
- Se ajustaron las vistas y se añadió `frontend/src/visual-refresh.css` como capa de estilos compartidos después del CSS existente.
- `corepack pnpm --filter @infraops/frontend run build` terminó correctamente; Vite advirtió que el bundle principal supera 500 kB. Se revisaron en navegador el resumen, el modal centrado, el detalle, nube, usuarios, auditoría y acceso MCP con datos simulados.
- Plan: `PLAN_DISENO_FRONTEND.md`. No se registraron datos sensibles.

## Avance — 2026-12-06 — Refactor del frontend

- Se adoptó el patrón React Router DOM de TechNova indicado por el usuario: `BrowserRouter` en el punto de entrada y `AppRouter` declarativo con rutas y guards visibles.
- Se integró Tailwind CSS y se usaron utilidades en el tablero y la página cloud. El ingreso local usa React Hook Form con Zod; formularios de servidor y conexión cloud validan con Zod antes de enviar.
- Se retiró el operador `void` de los manejadores asíncronos del frontend. Las acciones de instancias, descubrimiento y aprobaciones cloud mantienen estado de ejecución en la vista.
- Se guardó la preferencia de React en `AGENTS.md` para próximas tareas de este repositorio.
- Validación: instalación de dependencias y compilación del frontend completadas. La compilación informó el aviso habitual de tamaño del bundle.
- Plan y rutas no sensibles: `PLAN_REFACTOR_FRONTEND.md`.

## Avance — 2026-12-06 — Panel de métricas

- Se mejoró el resumen con indicadores de inventario y solicitudes, porcentaje de operaciones completadas, línea de actividad de siete días, distribución por estado y tabla PrimeReact ordenable con paginación.
- Las métricas derivan de las listas existentes de inventario y solicitudes visibles para la sesión; no se agregaron datos ni endpoints.
- Se añadieron PrimeReact, PrimeIcons y Chart.js al frontend y se actualizó el catálogo de desarrollo.
- Estado: implementación preparada; validación de compilación pendiente.
- Archivos: `frontend/package.json`, `pnpm-lock.yaml`, `frontend/src/main.tsx`, `frontend/src/pages/DashboardPages.tsx`, `frontend/src/molecules/ServerRow.tsx` (retirado), `frontend/src/styles.css`, `REGLAS_DESARROLLO.md`, `PLAN_DASHBOARD.md`.

## Acordado

El 2026-12-06 el usuario autorizó implementar directamente con el modelo activo, dejando sin efecto el reparto de agentes para esta tarea. Sol y Luna se detuvieron antes de continuar las ediciones.

Separar backend, frontend y contratos en paquetes pnpm. El desarrollo local puede ejecutar backend y frontend de forma independiente por HTTP; Compose y producción conservan HTTPS. Mantener los flujos de inventario, operación, aprobaciones y auditoría con permisos coherentes para las sesiones humanas y acceso independiente para los tokens MCP.

Documentar el diseño atómico, las responsabilidades de las funciones y los recursos que se deben reutilizar en [REGLAS_DESARROLLO.md](REGLAS_DESARROLLO.md).

## Implementado

- [MANUAL_USUARIO.md](MANUAL_USUARIO.md) documenta el acceso, los perfiles, las contraseñas locales y SSO, el inventario, las aprobaciones y los tokens.

- [AGENTS.md](AGENTS.md) registra las responsabilidades de Astra, Sol y Luna.
- El espacio de trabajo usa `backend/`, `frontend/` y `contracts/` con un solo lockfile pnpm. Express sirve el panel compilado, GraphQL y MCP en Compose/producción HTTPS. En desarrollo, Vite sirve el panel por HTTP y proxifica las rutas de API al backend HTTP.
- React Router usa un único árbol con layouts anidados para sesión, panel e inventario. El guard valida el destino de retorno y distingue sesión ausente, prohibición e indisponibilidad. Las pantallas montan sus propios hooks y usan enlaces navegables. La rama de inventario comparte los datos entre lista y detalle. El detalle cancela consultas cuando cambia el host o la revisión del inventario.
- El backend aplica permisos y alcance. GraphQL exige sesión humana, MCP exige token personal y la aprobación requiere a otra persona. Los cuatro perfiles locales siguen disponibles en desarrollo y pruebas. Producción exige OIDC y rechaza las sesiones y los tokens que pertenecen a identidades locales.
- `checkServerConnection` exige un servidor registrado, permiso de inventario y conexión, y alcance sobre ese servidor. SSH verifica la huella y ejecuta solo `hostname` con tamaño y tiempo acotados. WinRM valida el certificado TLS y pasa el modo y los argumentos al comando remoto. La auditoría registra si se confirmó la conexión.
- OIDC comprueba la firma del token de identidad con el JWKS del proveedor. Una falla transitoria de descubrimiento permite un nuevo intento.
- La migración de Prisma conserva el alcance de datos existentes con un indicador de alcance general y una lista no nula de servidores.
- [README.md](README.md) describe instalación, rutas, permisos y pruebas. [REGLAS_DESARROLLO.md](REGLAS_DESARROLLO.md) enlaza los componentes, hooks y contratos del panel y documenta cómo mantenerlos.

## Verificado

- Se añadió Docker Compose para PostgreSQL y la aplicación con frontend compilado. El servicio de migración ejecuta `prisma migrate deploy` antes del arranque. Un contenedor genera certificado TLS y secretos de desarrollo en un volumen nombrado. Los comandos usan un archivo de entorno Compose separado del `.env` raíz.
- `docker compose config --quiet` y la construcción Docker finalizaron correctamente. Un proyecto Compose aislado en el puerto alternativo 18443 quedó saludable; las dos migraciones se aplicaron y `/healthz` y el frontend respondieron HTTP 200. Se detuvo solo ese proyecto de validación.
- La instalación congelada con pnpm 9.15.9 y la compilación se completaron en el entorno anterior. Se generaron el cliente Prisma, el ejecutable de Node y los assets de Vite. `prisma validate` confirmó el esquema.
- Ocho pruebas automatizadas pasaron. Incluyen rutas HTTPS, exclusiones del fallback, 401 y 403, autenticación MCP, alcance, aprobación propia, rechazo de identidades locales en producción y retorno. El servidor SSH de prueba confirmó huella, rechazo antes de autenticar con otra huella y límites de la lectura. El proveedor OIDC HTTPS local confirmó descubrimiento, JWKS, verificación de PKCE, `state`, `nonce` y firma, y el acceso tras un inicio válido.
- El runner aplicó ambas migraciones desde cero y luego probó una actualización con filas anteriores en un PostgreSQL nativo efímero en loopback. El motor reportó 19.0, distribuido en el paquete de prueba `embedded-postgres@19.0.0-beta.20`. Prisma conservó los alcances general, vacío y parcial, sembró los cuatro perfiles y aplicó el filtro de tokens locales. Cinco carreras entre dos aprobadores produjeron una sola ejecución simulada por solicitud.
- El bundle de Vite pasó ocho escenarios en Happy DOM. Se comprobó retorno al detalle con consulta y fragmento, acceso 403, reintento tras caída de la API, bloqueo de usuarios para un lector, cancelación al cambiar de host, enlaces e historial atrás/adelante, host fuera del alcance y ruta desconocida.
- La instalación nativa histórica en `.local/` queda fuera del flujo soportado. Se dejaron intactos sus datos y procesos.

## Pendiente

- La prueba opcional con Edge se omitió. El lanzamiento del navegador con perfil temporal no fue autorizado.
- Verificar la instalación con su versión de PostgreSQL, el proveedor OIDC y los hosts SSH y WinRM de la empresa cuando estén configurados. Las pruebas locales usaron datos temporales y pares controlados para SSH y OIDC. Queda pendiente una sesión WinRM sobre TLS con un host configurado.

## Avance — 2026-12-06

- Se añadieron `pnpm dev` en backend y frontend para iniciarlos en terminales separadas; el comando raíz inicia ambos paquetes en paralelo.
- El backend usa HTTP y cookies no `Secure` cuando `PUBLIC_URL` es HTTP, omite HSTS en ese modo y exige HTTPS en producción. La URL pública local predeterminada es `http://localhost:5173`; Vite proxifica `/api`, `/auth`, `/mcp`, `/graphql` y `/healthz` a `http://127.0.0.1:3000`.
- Compose conserva su URL HTTPS, certificados y cookies seguras. No se modificaron `.local`, `.env`, certificados ni datos existentes.
- Se documentaron prerrequisitos, variables, PostgreSQL, migraciones, puertos y acceso local.
- Se agregaron verificaciones enfocadas para cookie HTTP y proxy de Vite.
- PostgreSQL de Compose publica `5432` solo en `127.0.0.1`, para el backend local. README documenta iniciar únicamente PostgreSQL con Compose, la URL local sin contraseña y cómo detenerlo; `down -v` elimina sus datos. No se iniciaron ni detuvieron servicios ni se modificaron datos existentes.
- `docker compose --env-file compose.env config --quiet` terminó correctamente.
- El backend y Prisma cargan el `.env` raíz o el archivo seleccionado por `INFRAOPS_ENV_FILE`. Las variables de proceso prevalecen y el HTTP del backend queda en loopback. Se conservaron `.env`, la instalación nativa anterior y los datos existentes.
- El arranque valida la conexión PostgreSQL con Prisma y deja el seed como operación explícita. Compose aplica migraciones y después ejecuta un job que crea solo perfiles ausentes. La rotación cambia la contraseña sin modificar nombre, rol, alcance ni excepciones.
- OpenCode 1.19.4 usa la URL y el bearer configurados por entorno.

### Verificación del 2026-12-06

- En el entorno anterior se verificaron la instalación congelada, el esquema Prisma, la comprobación de tipos y la suite de pruebas con pnpm 9.15.9. Prisma Client 7.10.1 y Vite compilaron. La suite reportó 10 pruebas aprobadas y una omitida, la prueba opcional de Edge.
- El PostgreSQL nativo temporal verificó las migraciones, el seed con Prisma CLI, la rotación de contraseña con una política personalizada y el arranque efectivo del backend compilado. `/healthz`, la portada y el inicio de sesión respondieron correctamente.
- OpenCode 1.19.4 se conectó al MCP de prueba por HTTPS con un bearer efímero y el certificado aportado al proceso. No se creó un token de usuario ni se conectó una instalación empresarial.
- `docker compose --env-file compose.env config --quiet` validó la configuración. El motor Docker Linux no estaba activo durante esta verificación, por lo que el nuevo job Compose queda pendiente de prueba bajo Docker.

### Documentación para Linux

- README, manual y reglas de desarrollo usan Bash, `pnpm` directo y Docker Engine con Compose. Se documentaron por separado el frontend y backend HTTP de desarrollo, el stack HTTPS de Compose y el despliegue HTTPS de producción.
- La guía de OpenCode exporta el token solo dentro de un subshell, con la entrada oculta, y permite indicar el certificado público de Compose para ese proceso.
- Esta revisión fue documental. No se ejecutó el flujo en un host Linux ni se modificaron la configuración activa, los datos o los servicios.

## Integración AWS y Azure del 2026-12-06

- Se añadieron proveedores AWS EC2 y Azure Virtual Machines mediante sus SDK oficiales. `INFRAOPS_CLOUD_CONNECTIONS` configura cuentas/suscripciones, regiones e identidades del backend. No se consultaron cuentas cloud reales ni se leyeron credenciales corporativas durante la implementación.
- Prisma modela instancias importadas y solicitudes de ciclo de vida en tablas nuevas, conservando los servidores y las solicitudes de servicios anteriores. La importación usa identidad única por proveedor, ámbito, región y recurso. El alcance de usuarios admite también los UUID de instancias cloud.
- La ruta `/nube` permite descubrir, importar, consultar estado y solicitar start/stop/restart. En Azure stop detiene y desasigna. Los servicios internos siguen usando el inventario SSH/WinRM. Las importaciones cloud no requieren inventar credenciales del sistema operativo.
- La aprobación humana se realiza en GraphQL desde el panel, con otra persona y revalidación del solicitante. Una transición atómica y un índice parcial impiden envíos o solicitudes activas duplicadas. La aceptación de la API produce `submitted`; la conciliación confirma el resultado observado. Los errores de envío dejan `unknown` y no provocan reintentos automáticos de mutaciones. MCP expone listado, estado y solicitudes, sin herramientas de aprobación.
- [GUIA_NUBE.md](GUIA_NUBE.md) explica identidades, permisos, configuración Linux, comportamiento de apagado y conciliación. El catálogo de componentes incluye los hooks y organismos cloud.

### Verificación de la integración cloud

- La compilación de contratos, Prisma Client, backend y frontend pasó con `pnpm build`.
- La suite ejecutada con Node aprobó 14 pruebas y omitió 2 opcionales (OpenCode y navegador), sin fallos. Se indicó `OPENSSL_BIN` porque OpenSSL no estaba en PATH. Las nuevas pruebas cubren ámbitos, importación repetida, permisos revocados, autoaprobación, decisiones concurrentes, errores saneados, comandos SDK y separación GraphQL/MCP. Los adaptadores usan pares controlados en estas pruebas.
- El runner PostgreSQL nativo temporal aprobó las migraciones desde cero y sobre datos anteriores, el seed, el arranque y las pruebas previas. También verificó la migración cloud, importaciones y solicitudes concurrentes, una única ejecución simulada por aprobación, conciliación y auditoría con Prisma real. El clúster temporal se cerró al terminar.
- Happy DOM aprobó 10 escenarios, incluidos el acceso directo cloud de Reader y el recorrido Admin para descubrir, importar y solicitar encendido. Esta verificación usa respuestas controladas.
- Quedan pendientes configurar identidades y perfiles reales, aplicar la nueva migración en la instalación destino y probar una VM autorizada por proveedor. La validación no ejecutó operaciones contra AWS o Azure ni desplegó cambios sobre servicios corporativos. El flujo de Linux está documentado y no se probó en un host Linux durante este turno.

## Alta cloud por formulario del 2026-12-06

- Se añadió **AWS y Azure → Añadir conexión**. Root/Admin con `cloud:configure`, descubrimiento y alcance general pueden registrar los datos de cuenta/suscripción, regiones e identidad. AWS admite claves, rol de ejecución y perfil; Azure admite secreto de aplicación, identidad administrada/federada y CLI de desarrollo.
- La tabla Prisma `cloud_connections` guarda los perfiles cifrados con AES-256-GCM y un evento de auditoría transaccional. La mutación devuelve solo los metadatos públicos. Las conexiones se cargan dinámicamente desde PostgreSQL y se combinan con las de entorno. `INFRAOPS_CLOUD_CONNECTIONS` puede permanecer vacío para configurar desde el panel.
- El formulario usa un diálogo nativo, campos etiquetados y un hook de guardado. Los cambios de proveedor/autenticación limpian los secretos del estado y al cerrar se desmontan sus campos. La conexión se selecciona tras guardar; la comprobación del acceso real ocurre al descubrir.
- La compilación pasó. La suite Node aprobó 15 pruebas, con 2 opcionales omitidas. Las pruebas de formulario validaron permisos, cifrado, recarga de las conexiones y respuestas GraphQL sin secretos. Happy DOM aprobó 11 escenarios, incluido el guardado y selección mediante el nuevo formulario.
- El runner de PostgreSQL temporal terminó correctamente y aplicó la nueva migración. Comprobó persistencia del perfil cifrado, su reconstrucción mediante una nueva instancia del servicio y el evento de auditoría asociado. El clúster temporal se cerró al finalizar.
- La nueva migración debe aplicarse a la instalación destino. Las identidades y cuentas reales siguen pendientes de configuración; estas comprobaciones usaron credenciales ficticias sin llamadas a las APIs cloud reales.
- En la instalación local activa se aplicaron `20261206000000_cloud_instances` y `20261206010000_cloud_connection_form` a PostgreSQL `127.0.0.1:5432/infraops`. El despliegue de migraciones terminó correctamente. Se verificaron HTTP 200 en el backend `/healthz` y en `http://localhost:5173/nube`. No se registró ninguna cuenta cloud real.

### Corrección del fallo del formulario (2026-12-06)

- El formulario de alta de servidores y las consultas de inventario fallaban con `The column servers.location does not exist in the current database` en `prisma.server.findMany()` y `prisma.server.create()`.
- Causa: la migración `20261206020000_server_location` (enum `ServerLocation` y columna `servers.location`) estaba declarada en el esquema pero no aplicada a la instalación local; solo se habían desplegado las dos migraciones cloud anteriores.
- Se ejecutó `pnpm db:deploy`; la migración se aplicó sin errores sobre `127.0.0.1:5432/infraops`.
- Verificación con sesión local root: `GET /healthz` → 200, `POST /api/auth/local` → 200 y `query { servers { id name location } }` → 200 con `data.servers: []` (sin errores de Prisma).

## Fase local 1 del plan MCP — 2026-12-06

### Objetivo

Actualizar únicamente la plantilla HTML externa de prueba, dejar documentada la regla de registro de tareas del repositorio y registrar el estado, sin conexiones al host.

### Archivos involucrados

- `C:\Users\Camilo Parra\AppData\Local\Temp\opencode\index.html` — actualizado como demo genérica, autocontenida, accesible y responsive.
- `AGENTS.md` — exige que cada tarea del repositorio deje o actualice un registro/plan con Objetivo y Archivos involucrados, estado y validación, sin secretos.
- `PLAN_ADMINISTRACION_MCP.md` — crítica del HTML anterior, estado y validación de fase 1, archivos y bloqueo de fase 2.
- `CONTEXTO.md` — este registro.

La versión anterior mostraba datos concretos del servidor y afirmaba un estado publicado; la nueva solo ilustra una publicación estática y no revela datos de infraestructura. La revisión local se limita al HTML y no requiere iniciar servicios.

**Estado:** fase local 1 completada. **Bloqueo:** la comprobación de TCP/80 indicada por el usuario dio `false`; no continuar a SSH, instalación de nginx ni publicación hasta que el usuario abra el puerto. No se hicieron conexiones remotas ni se tocaron `.env`, `.local`, la base de datos, tokens o llaves.
## Intento autorizado de fase 2 MCP — 2026-12-06

### Objetivo

Inspeccionar por SSH el servidor `prueba` antes de instalar nginx o modificar contenido; continuar solo si se puede verificar la configuración existente y evitar alterar otros sitios.

### Archivos involucrados

- Servidor (solo destinos previstos, no modificados): `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo` y `/etc/nginx/sites-enabled/infraops-demo`.
- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.

### Resultado y estado

El usuario confirmó que abrió TCP/80 en el Security Group. La prueba pública `false` ocurrió antes de instalar nginx, cuando no había listener; no permite concluir que la regla esté cerrada. La llave indicada está disponible localmente y la verificación estricta de host encontró una entrada existente; no se leyó ni imprimió la llave.

El comando de inspección SSH a `ubuntu@3.133.88.36`, con verificación estricta de host, modo no interactivo y timeout de 10 segundos, terminó con `Connection timed out` al conectar con TCP/22. No se ejecutó el comando remoto, así que los vhosts y symlinks no pudieron inspeccionarse. No se modificaron archivos del servidor: nginx no se instaló, el HTML no se copió y no se creó ni alteró configuración. No se cambió el Security Group ni se hicieron reintentos o pruebas adicionales de red.

**Estado:** fase 2 bloqueada por falta de conectividad SSH desde este entorno; reanudar cuando haya una vía SSH autorizada. Fases 3 y 4 no iniciadas. Si nginx escucha y la prueba pública falla, recoger evidencia y parar sin buscar bypass.
## Nueva autorización de fase 2 MCP — 2026-12-06

### Objetivo

Validar el fingerprint ECDSA de la instancia `prueba` y, solo después de una coincidencia exacta, continuar fase 2 usando `18.223.131.86`. El usuario confirmó que es la misma instancia y autorizó esa IP para esta fase. El perfil/registro InfraOps en la base de datos continúa apuntando a `3.133.88.36`; se mantiene sin cambios y no se debe usar MCP contra ese registro obsoleto.

### Archivos involucrados

- Host, destinos previstos solo tras verificación: `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo`, `/etc/nginx/sites-enabled/infraops-demo`.
- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.

### Checks y resultado

- El usuario reporta TCP/22=True y TCP/80=True en `18.223.131.86`; no se modificaron reglas de red.
- La llave local indicada y `ssh-keyscan`/`ssh-keygen` están disponibles. No se leyó ni imprimió la llave.
- Se intentó obtener solo la clave pública ECDSA con `ssh-keyscan -T 10 -t ecdsa 18.223.131.86` y compararla con el fingerprint aportado por el usuario. No se recibió clave; no fue posible verificar la coincidencia.
- No se intentó autenticación SSH. No se ejecutaron comandos remotos, no se inspeccionó configuración/symlinks y no se instaló nginx, publicó HTML ni modificó archivos o servicios del host.
- No se utilizó MCP token ni se modificó el perfil/registro o la base de datos.

**Estado:** fase 2 bloqueada por falta de fingerprint verificable; detenerse y reanudar únicamente tras verificar coincidencia exacta. Fase 3 no iniciada.
## Diagnóstico de claves SSH de fase 2 — 2026-12-06

### Objetivo

Consultar los tipos de clave de host ED25519, RSA y ECDSA en `18.223.131.86` y compararlos exclusivamente con las huellas confiables comunicadas por el usuario, sin autenticación SSH hasta obtener una coincidencia.

### Archivos involucrados

- Host (sin cambios): destinos previstos `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo` y `/etc/nginx/sites-enabled/infraops-demo`; no se inspeccionaron ni escribieron.
- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.

### Checks y resultado

- El usuario reporta TCP/22=True y TCP/80=True en `18.223.131.86`.
- `ssh-keyscan -T 10 -t ed25519,rsa,ecdsa 18.223.131.86` terminó con código 1 y no produjo claves de host utilizables. No se calculó fingerprint para comparar con las huellas ECDSA y ED25519 confiables proporcionadas.
- No se creó archivo `known_hosts` temporal porque no hubo ninguna clave que coincidiera. No se autenticó por SSH ni se ejecutaron comandos remotos.
- No se inspeccionó ni modificó nginx, sitios, symlinks, archivos o servicios. No se publicó la página ni se modificó el Security Group.
- El registro/base de datos sigue apuntando a `3.133.88.36` y no se tocó. No se usó MCP token.

**Estado:** fase 2 bloqueada; no aceptar ninguna clave ni continuar hasta obtener una coincidencia exacta con una huella confiable. Fase 3 no iniciada.
## Comparación de fingerprints y fallo SSH estricto — 2026-12-06

### Objetivo

Comparar las claves públicas aportadas para `18.223.131.86` solo con fingerprints confiables y, tras coincidencia, inspeccionar el host con `StrictHostKeyChecking=yes`.

### Archivos involucrados

- Host (sin cambios): destinos previstos `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo` y `/etc/nginx/sites-enabled/infraops-demo`; no inspeccionados ni escritos.
- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.
- Se creó en la raíz y luego se eliminó un `known_hosts` temporal con solo las claves ECDSA y ED25519 coincidentes.

### Resultado

Los fingerprints calculados localmente fueron: ECDSA `SHA256:Npznf4wDISsvE3q/QziisPf4vaWtjqeeJCn3+16kHWg` (coincide exactamente con el confiable), ED25519 `SHA256:dpY6NRo+XKNIYz6ETBljGkEpDttw2A6Ca3wtSqhtOU0` (coincide exactamente) y RSA `SHA256:gnf4BRsJDhY0dUJtKdINZWAfPtmnL3+XgQyYXtHNgP0` (sin coincidencia confiable).

El SSH con `StrictHostKeyChecking=yes`, `UserKnownHostsFile` temporal y algoritmos ECDSA/ED25519 falló con `No ECDSA host key is known for 18.223.131.86` / `Host key verification failed`. No se autenticó con la llave de usuario ni se ejecutó el comando remoto. No se inspeccionó nginx, ni se instaló, configuró o publicó nada. El archivo temporal local fue eliminado.

El perfil/DB conserva `3.133.88.36`; no se modificó ni se usó MCP. **Estado:** fase 2 bloqueada por la verificación estricta; host sin cambios, fase 3 no iniciada.
## Diagnóstico local de StrictHostKeyChecking — 2026-12-06

### Objetivo

Aislar si el rechazo SSH fue causado por la sintaxis/ruta de `known_hosts`, el alias del host o la clave ECDSA presentada, sin relajar la validación ni realizar una segunda conexión.

### Archivos involucrados

- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.
- `known_hosts` temporal de diagnóstico en la raíz: eliminado después de las comprobaciones.
- Host: sin cambios; no se ejecutó ningún comando remoto ni se inspeccionó nginx.

### Checks y causa

`ssh-keygen -lf` sobre las líneas exactas proporcionadas dio: ECDSA `SHA256:Npznf4wDISsvE3q/QziisPf4vaWtjqeeJCn3+16kHWg` (coincide), ED25519 `SHA256:dpY6NRo+XKNIYz6ETBljGkEpDttw2A6Ca3wtSqhtOU0` (coincide) y RSA `SHA256:gnf4BRsJDhY0dUJtKdINZWAfPtmnL3+XgQyYXtHNgP0` (sin fingerprint confiable coincidente).

`ssh-keygen -F 18.223.131.86 -f <archivo temporal>` encontró la entrada (código 0). `ssh -G` confirmó las rutas temporales de `UserKnownHostsFile`/`GlobalKnownHostsFile`, `StrictHostKeyChecking=yes`, los algoritmos `ecdsa-sha2-nistp256,ssh-ed25519`, y el hostname/IP exactos; no había `HostKeyAlias`. Por ello, el primer rechazo no se explica por formato, ruta o alias local. OpenSSH informó `No ECDSA host key is known for 18.223.131.86`: el extremo presentó una clave ECDSA que no se pudo asociar a la entrada confiable. No se extrajo el fingerprint de esa clave y no se hizo otro intento.

**Estado:** fase 2 bloqueada; no autenticación, no cambios en host/SG/perfil DB, y fase 3 no iniciada.
## Intento estricto ED25519 de fase 2 — 2026-12-06

### Objetivo

Comprobar la huella ED25519 exacta proporcionada, construir una entrada `known_hosts` local verificable y hacer una sola conexión SSH de inspección con `BatchMode=yes` y `StrictHostKeyChecking=yes`.

### Archivos involucrados

- Host (sin cambios): `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo` y `/etc/nginx/sites-enabled/infraops-demo` eran destinos previstos; no se inspeccionaron ni escribieron.
- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.
- `known_hosts` temporal local: creado con la clave ED25519 confiable y eliminado tras el rechazo.

### Resultado

`ssh-keygen -lf` confirmó la huella ED25519 `SHA256:dpY6NRo+XKNIYz6ETBljGkEpDttw2A6Ca3wtSqhtOU0`; `ssh-keygen -F 18.223.131.86` encontró la entrada. `ssh -G` confirmó hostname/IP, algoritmo `ssh-ed25519`, rutas de known_hosts y `StrictHostKeyChecking=yes`.

La única conexión falló con `No ED25519 host key is known for 18.223.131.86` y `Host key verification failed`. No se autenticó con la llave de usuario, no se ejecutó el comando remoto ni se obtuvo el fingerprint presentado por esa conexión. No se puede determinar si el extremo difiere de la evidencia de depuración del usuario o hay otra discrepancia en la ruta de conexión. No se reintentó.

No se inspeccionó ni modificó nginx, no se instaló ni publicó nada, y no se tocó host, Security Group, perfil/base de datos o MCP. **Estado:** fase 2 bloqueada; fase 3 no iniciada.
## Reintento de inspección SSH con quoting solicitado — 2026-12-06

### Objetivo

Usar la entrada ED25519 con fingerprint confiable en `known_hosts` temporal correctamente citado, `BatchMode=yes` y `StrictHostKeyChecking=yes`, y solo tras autenticar inspeccionar nginx y webroot.

### Archivos involucrados

- Host (sin cambios): `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo`, `/etc/nginx/sites-enabled/infraops-demo`; no inspeccionados ni escritos.
- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.
- `known_hosts` temporal local: entrada ED25519 verificada; eliminado después del intento fallido.

### Resultado

La llave local indicada y el HTML aprobado estaban disponibles; no se leyó la llave. `ssh-keygen -lf` confirmó la huella ED25519 confiable y `ssh-keygen -F` encontró la IP. `ssh -G` mostró la ruta temporal correctamente citada, `StrictHostKeyChecking=yes` y `HostKeyAlgorithms=ssh-ed25519`.

La única conexión volvió a fallar con `No ED25519 host key is known for 18.223.131.86` y `Host key verification failed`. No se autenticó ni se ejecutó el comando remoto, así que no se inspeccionó nginx/webroot ni se instaló o publicó nada. El fingerprint presentado por esta conexión no fue obtenido; no se hicieron más intentos. El archivo temporal se eliminó.

No se modificaron host, SG/firewall ni perfil/DB (`3.133.88.36`); no se usó MCP. **Estado:** fase 2 bloqueada, fase 3 no iniciada.
## Requisito pendiente de autenticación SSH adaptable — 2026-12-06

### Objetivo

Registrar para el diseño futuro del conector/servicio y administración MCP que cada host puede requerir modos distintos de autenticación SSH, sin implementarlos en este seguimiento.

### Archivos involucrados

- `PLAN_ADMINISTRACION_MCP.md` — añadido requisito de diseño pendiente para conexión por host/usuario/puerto y modos de autenticación.
- `CONTEXTO.md` — este registro.

### Requisito acordado

Abstraer la conexión SSH por host, usuario y puerto, y admitir según las capacidades del servidor llave privada o password/keyboard-interactive, incluyendo password más desafío 2FA con solicitud interactiva dentro de la sesión. No asumir que todos los hosts usan llave privada. Los OTP/códigos nunca se persisten, registran, auditan ni reutilizan. Una interacción MCP con MFA puede requerir pausa y continuación segura, con desafío efímero, de un solo uso, vinculado a la sesión/usuario/servidor, con expiración y cancelación; no debe convertirse en bypass ni autenticación automática. Un servidor password-only o con MFA podría no ser automatizable hasta implementar la UX segura de challenge, y debe quedar bloqueado en lugar de omitir el segundo factor.

**Estado:** requisito pendiente, sin implementación. El estado actual de fase 2 permanece bloqueado por el rechazo de `StrictHostKeyChecking` en este entorno; fase 3 no iniciada. No se modificaron código, host, perfiles/DB, `.env`, `.local`, secretos ni firewall.
## SSH local del usuario exitoso; acceso del agente bloqueado — 2026-12-06

### Objetivo

Obtener primero la inspección de solo lectura de nginx, sitios y webroot de la fase 2. Usar SSH desde este entorno solo si la clave ED25519 temporal y `StrictHostKeyChecking=yes` autentican sin errores.

### Archivos involucrados

- Host (sin cambios): destinos previstos `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo`, `/etc/nginx/sites-enabled/infraops-demo`; no inspeccionados ni escritos.
- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.
- `known_hosts` temporal local: entrada ED25519 validada, eliminado tras el fallo.

### Resultado

El usuario confirmó que su PowerShell conectó exitosamente con StrictHostKeyChecking y la huella ED25519 confiable; `hostname` devolvió `ip-172-31-34-89`. En este entorno, la llave está disponible, `ssh-keygen -lf` y `ssh-keygen -F` validan el fingerprint/entrada, y `ssh -G` confirma quoting correcto con espacios. Sin embargo, la única conexión local de este intento volvió a fallar con `No ED25519 host key is known for 18.223.131.86` y `Host key verification failed`. No se autenticó ni se ejecutó el comando remoto. No se repitió. Se eliminó el archivo temporal.

No se inspeccionó ni modificó nginx, webroot, host, firewall, perfil/DB (`3.133.88.36`) o MCP; no se inició fase 3. **Estado:** despliegue fase 2 pendiente. Para avanzar, solicitar al usuario la salida de inspección de solo lectura mediante la sesión PowerShell que ya logró conectar.

## Seguimiento de administración MCP — 2026-12-06

### Objetivo

Actualizar el resultado reportado de fase 2 y entregar localmente las fases 3 y 4 del plan: operaciones MCP de archivos y comandos con límites, autorización, auditoría y fixtures, sin conectar al servidor real.

### Fase 2 según el usuario

El usuario informó que publicó la demo en `18.223.131.86`: nginx `1.28.3` activo, vhost por defecto intacto, sitio dedicado `/var/www/infraops-demo`, `nginx -t` correcto, HTTP 200 local y público y marcador UTF-8 `Una página sencilla` confirmado. Estos datos se registran como reporte del usuario, no como una validación remota del agente. El cambio reportado corresponde al HTML y al site nginx dedicados. No se alteró SG/firewall. La base de datos/perfil InfraOps sigue apuntando a `3.133.88.36`, sin modificar y sin usar MCP.

### Implementación

- Añadidas herramientas MCP `servers.list_files`, `servers.download_file`, `servers.write_file`, `servers.deploy` y `servers.run_command`.
- Lectura/descarga usan `servers:read`; escritura/despliegue usan `servers:write`; todos respetan alcance por servidor y solo SSH. La raíz queda fijada a `/var/www/infraops-demo`. Se rechazan rutas no válidas, symlinks y archivos ocultos. Listado: máximo 100; transferencia: 1 MiB. Solo `index.html` se puede escribir/publicar; publicación UTF-8, validación HTML básica y reemplazo atómico SFTP.
- El backend no ejecuta el HTML como comando; nginx lo sirve al navegador, por lo que la publicación requiere contenido revisado.
- Comandos estructurados permitidos: hostname, uptime, uso de disco/memoria, estado y validación de nginx, iniciar/recargar/reiniciar nginx. Requieren Root/Admin **y** `servers:exec`, con tiempo de 15 segundos y salida máxima de 64 KiB; no se acepta shell ni parámetros libres y no hay acción `stop`.
- Se limita el JSON de MCP a 2 MiB detrás del rate limit. Las auditorías incluyen actor, rol, servidor, operación, resultado, duración y correlation ID, sin secretos ni contenido.
- El SSH existente conserva llave/password cifrados. `keyboard-interactive`/MFA no está implementado: se rechaza explícitamente, no se pide ni registra OTP. La UX segura de challenge/continuación queda pendiente. No se añadió auth nueva ni se cambió DB/perfiles. WinRM queda sin estas herramientas y se rechaza.

### Archivos involucrados

Espacio de trabajo modificado: `backend/src/interfaces/server-connector.ts`, `backend/src/connectors/ssh-connector.ts`, `backend/src/services/infrastructure-service.ts`, `backend/src/controllers/mcp-controller.ts`, `backend/src/app.ts`, `backend/test/admin-tools.test.mjs` (nuevo), `backend/test/panel.test.mjs`, `backend/test/protocols.test.mjs`, `README.md`, `MANUAL_USUARIO.md`, `PLAN_ADMINISTRACION_MCP.md` y este `CONTEXTO.md`.

Host, solo según reporte de fase 2: `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo` y `/etc/nginx/sites-enabled/infraops-demo`; no se volvió a acceder. Revisados sin cambio: contratos, tipos, WinRM, configuración/permisos, `opencode.json`, `frontend/src/pages/DashboardPages.tsx` y `REGLAS_DESARROLLO.md`. `AGENTS.md` conserva la regla vigente de documentar Objetivo y Archivos involucrados, sin cambios en este avance. No se tocaron `.env`, `.local`, DB, perfil, tokens, llaves, firewall o HTML externo.

### Verificación y límites

- `pnpm typecheck` de todo el workspace pasó después de los cambios; también compilaron contratos y backend.
- Pruebas dirigidas: 13 aprobadas, 2 opcionales omitidas (OpenCode y navegador). Cubren MCP, autorización/alcance, overrides, comandos y rutas no permitidos, tamaño, auditoría, list/download/write/deploy con fixture, SSH fingerprint y rechazo MFA. Se seleccionó localmente `OPENSSL_BIN` sin mostrar material secreto.
- `opencode.json` ya referencia `{env:INFRAOPS_MCP_URL}` y `{env:INFRAOPS_MCP_TOKEN}` sin valores literales. No se verificó la sesión OpenCode. Ambas variables no están configuradas en este entorno (solo se comprobó su presencia booleana).
- No se ha operado el servidor con las herramientas nuevas. Sigue pendiente resolver con autorización explícita la diferencia entre el perfil DB `3.133.88.36` y el host publicado `18.223.131.86`. La cuenta SSH del destino deberá poder escribir en la raíz y el SFTP debe admitir `posix-rename@openssh.com`; los comandos nginx requieren permisos exactos `sudo -n`.

**Estado:** fase 2 completada según reporte del usuario; implementación local de fases 3 y 4 entregada. No se inició fase 3 remota.

## CI y promoción automática develop → main — 2026-12-06

### Objetivo

Ejecutar validaciones en pull requests y pushes a `develop` y `main`, y solicitar la promoción automática `develop` → `main` únicamente después de que pase el CI de ese push, sin desplegar producción.

### Archivos involucrados

- `.github/workflows/ci.yml` — CI de monorepo y job de promoción condicionado al éxito del CI en push a `develop`.
- `.gitignore` — excluye la regla local.
- `REGLAS_GIT_LOCAL.md` — reglas locales de ramas y commits; ignorado por Git.
- `README.md` — instrucciones públicas de CI y ajustes manuales de GitHub requeridos.
- `CONTEXTO.md` — este registro.

### Resultado y validación

CI configura Node 22 y pnpm 9.15.9, instala con lockfile congelado, proporciona una URL PostgreSQL ficticia solo al job y ejecuta `pnpm typecheck` y `pnpm test`. Las acciones de promoción quedan acotadas a `develop` → `main`, comprueban que la rama no avanzó desde el commit validado, reutilizan un PR existente y solicitan squash auto-merge con permisos de escritura concedidos solo al job correspondiente.

Validación: `pnpm typecheck` pasó; `pnpm test` pasó con 21 pruebas aprobadas y 2 opcionales omitidas al indicar el OpenSSL ya disponible en Git for Windows (sin instalar paquetes). `git check-ignore -v REGLAS_GIT_LOCAL.md` confirmó la exclusión exacta. `actionlint`, PyYAML y parsers YAML locales no están disponibles; se revisó estáticamente la estructura y sintaxis YAML del workflow. No se configuró CD/despliegue, Settings remoto, reglas de ramas, tokens ni secretos. La promoción efectiva depende de habilitar Auto-merge y squash, permitir a Actions crear PR y requerir `CI / verify` para `main`.

## Ajuste del nombre del check CI — 2026-12-06

### Objetivo

Corregir el nombre visible del check para que coincida con el requerido `CI / verify`.

### Archivos involucrados

- `.github/workflows/ci.yml` — el workflow mantiene `name: CI`; el job `verify` ahora usa `name: verify`.
- `CONTEXTO.md` — este registro.

### Resultado y validación

La combinación workflow/job produce el check `CI / verify`, que coincide con README y la instrucción de protección de `main`. Revisión estática YAML: estructura `jobs.verify.name` y separación de indentación verificadas; no se instalaron paquetes. No se repitieron `pnpm typecheck` ni `pnpm test`, porque el cambio afecta solo el YAML.
