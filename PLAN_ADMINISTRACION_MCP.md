# Plan de administración del servidor mediante MCP

## Objetivo y alcance

El objetivo es administrar mediante MCP el perfil/servidor **`prueba`** autorizado en InfraOps, limitado a ese servidor. El usuario confirmó que **`18.223.131.86`** es la misma instancia y autorizó usar esa IP para la fase 2. El registro/base de datos sigue apuntando a **`3.133.88.36`**, ahora obsoleto para esta fase: no modificarlo ni usar MCP contra ese registro hasta que el usuario autorice resolver la discrepancia.

El archivo `C:\Users\Camilo Parra\AppData\Local\Temp\opencode\index.html` será únicamente un artefacto HTML de prueba para validar la publicación web. **La página no es el propósito del trabajo**: el propósito es disponer de capacidades MCP controladas para listar, transferir, publicar y administrar el servidor autorizado.

El registro conserva el alcance y las fases acordadas; los resultados más recientes al final prevalecen sobre los estados históricos. La planificación inicial no autorizó conexiones ni cambios remotos; posteriormente el usuario autorizó la fase 2 y reportó su finalización. Esta implementación de fases 3 y 4 fue únicamente local. No se incluyen valores de secretos, tokens, contraseñas ni contenido de llaves privadas.

> **Estado más reciente:** el usuario reporta la fase 2 publicada y validada en `18.223.131.86`; las fases 3 y 4 se implementaron solo en el espacio de trabajo con fixtures locales. No se usó MCP contra el perfil/DB que aún apunta a `3.133.88.36`, ni se modificó el host remoto durante esta implementación.

## Requisito de diseño pendiente: autenticación SSH adaptable

Este requisito aplica al diseño futuro del conector/servicio y de los flujos de administración MCP. La llave y la contraseña ya disponibles en el inventario permanecen protegidas por el cifrado existente; no se añadió un modo de autenticación ni almacenamiento nuevo. Esta implementación rechaza explícitamente `keyboard-interactive`/MFA porque todavía no existe una UX segura para solicitar y continuar un desafío.

- Abstraer la conexión por host, usuario y puerto, y seleccionar el modo de autenticación de acuerdo con las capacidades configuradas y anunciadas por cada servidor; no asumir que todos los hosts usan llave privada.
- Diseñar soporte para autenticación por llave privada y para password/keyboard-interactive, incluyendo flujos de password más un desafío 2FA cuando el servidor lo requiera. Los desafíos deben solicitarse interactivamente dentro de la sesión iniciada por el usuario.
- Una interacción MCP que requiera MFA puede necesitar pausar y continuar la operación de forma segura: desafío de vida corta y de un solo uso, vinculado a la misma sesión, usuario y servidor; expiración y cancelación claras; revalidación antes de continuar.
- Nunca persistir ni registrar OTP/códigos de desafío, no enviarlos a auditoría y no reutilizarlos. No convertir una pausa por MFA en un bypass, autenticación desatendida, reintento automático de códigos ni degradación a un modo más débil.
- Un servidor password-only o con MFA interactivo podría no ser automatizable desde MCP hasta que exista una UX segura de solicitud y continuación del desafío. En ese caso, informar el bloqueo y no omitir el segundo factor.
- La selección del modo de autenticación no modifica los controles de verificación estricta de la clave de host, autorización por rol ni alcance del servidor.

## Fases acordadas

Se ejecutarán en este orden, sin saltar las dependencias externas:

### 1. Crear la plantilla HTML de prueba

- Preparar un HTML genérico, accesible y responsive, autocontenido y sin dependencias de CDN, para comprobar que se puede publicar una página estática.
- Guardar el artefacto en `C:\Users\Camilo Parra\AppData\Local\Temp\opencode\index.html`.
- Mantenerlo independiente del Dashboard de InfraOps. No convertirlo en el objetivo funcional ni usarlo para mostrar datos o credenciales.
- Validar localmente la estructura, los estados responsive y la ausencia de solicitudes a recursos externos.

#### Diseño propuesto para el HTML demo

**Paleta:**

| Nombre | Hex | Uso |
|---|---|---|
| Tinta nocturna | `#17212B` | Texto principal y encabezado |
| Verde pino | `#176B5B` | Acción principal y acentos |
| Menta clara | `#DDF3E8` | Superficies de estado y fondos secundarios |
| Marfil | `#F7F5EF` | Fondo general |
| Ámbar | `#D99A2B` | Indicadores y detalles de énfasis |

**Tipografías locales:** usar `system-ui, "Segoe UI", Arial, sans-serif` para texto y `ui-monospace, Consolas, monospace` solo para etiquetas técnicas. No descargar fuentes ni depender de servicios externos.

**Wireframe textual:**

- **Escritorio:** franja superior compacta con nombre de la demo y etiqueta “prueba de publicación”; columna principal con título, una frase breve y un botón ilustrativo sin envío; a un lado, tarjeta de estado con “Página publicada” y una marca visual; pie con la dirección de prueba, sin datos sensibles.
- **Móvil:** encabezado en una línea o dos; contenido y tarjeta apilados a ancho completo; botón de ancho cómodo; márgenes y tipografía fluidos, sin desplazamiento horizontal.

**Principios distintivos:** estética editorial de infraestructura, contraste claro entre fondo marfil y tinta oscura, acentos verdes con ámbar reservado para estados, jerarquía tipográfica y espacios generosos; controles semánticos, foco visible y contraste accesible. CSS y recursos deben residir en el propio HTML o ser del sistema local.

### 2. Instalar nginx y publicar la prueba

- Conectarse por SSH únicamente a la instancia autorizada **`prueba` (`18.223.131.86`)**, con usuario `ubuntu` y la llave local indicada, sin leer ni imprimir su contenido. Antes de autenticar, comparar el fingerprint ECDSA obtenido por SSH con `SHA256:Npznf4wDISsvE3q/QziisPf4vaWtjqeeJCn3+16kHWg`; si no se obtiene o no coincide exactamente, detenerse sin aceptar el host.
- Instalar nginx y preparar un directorio dedicado para la página de prueba, con permisos mínimos y configuración de sitio limitada a ese contenido estático.
- **Dependencia de red:** el usuario confirmó que abrió TCP/80 en el Security Group. No se cambiarán reglas de red desde MCP ni desde esta tarea. Una prueba pública `false` anterior a nginx no demuestra que la regla esté cerrada, pues aún no había listener.
- Tras inspeccionar la configuración y symlinks existentes, publicar el HTML, validar nginx y comprobar HTTP local y público. Si la prueba pública falla cuando nginx ya esté escuchando, recoger evidencia y parar; no buscar bypass.

### 3. Incorporar herramientas MCP acotadas

Implementar y documentar herramientas MCP para listar, descargar, subir y desplegar archivos, además de operaciones administrativas limitadas. Reutilizar el token MCP existente: no crear, revelar, registrar en logs ni rotar su valor como parte de este plan.

#### Autorización y ejecución

- Las herramientas solo operan sobre servidores registrados y dentro del alcance del usuario autenticado; para este flujo, el destino es `prueba`.
- La ejecución directa requiere simultáneamente el rol **Root o Admin** y el permiso `servers:exec`. No basta con un override de permiso para ampliar este acceso a Operator o Reader.
- `servers:exec` es una operación directa, sin solicitud de segundo aprobador. La ausencia de segundo aprobador no elimina la autorización por rol, el alcance por servidor, las listas permitidas, los límites ni la auditoría.
- No aceptar shell arbitrario, argumentos libres, tuberías, redirecciones, sustitución de comandos, scripts, `sudo` genérico ni ejecución en servidores no registrados.
- Lista inicial de operaciones admitidas, expresada como identificadores y parámetros estructurados (no como texto de shell libre):
  - Lectura/diagnóstico: `hostname`, `uptime`, `df -hP`, `free -m`, `systemctl status nginx --no-pager` y `nginx -t`.
  - Administración de nginx: `systemctl start nginx`, `systemctl reload nginx` y `systemctl restart nginx`. No incluir `stop` en el conjunto inicial.
  - Toda modificación fuera de esta lista exige revisión y cambio explícito del plan y de las pruebas.

#### Transferencia y despliegue de archivos

- `servers.write_file` y las operaciones de lectura/descarga deben verificar permiso, rol cuando corresponda, registro y alcance del servidor antes de abrir una sesión SSH.
- Limitar la raíz autorizada a `/var/www/infraops-demo`. En la primera versión, permitir escribir/desplegar solo `index.html` y leer/descargar únicamente archivos publicados explícitamente dentro de esa raíz.
- Rechazar rutas absolutas proporcionadas por el cliente, `..`, rutas codificadas equivalentes, enlaces simbólicos, nombres ocultos y cualquier destino que escape de la raíz permitida. El servidor y la raíz deben resolverse desde configuración confiable, no desde texto arbitrario de la solicitud.
- Limitar cada transferencia a **1 MiB**, exigir UTF-8 para el HTML de la primera versión y aplicar tiempos máximos, límites de respuesta y rate limit. No ofrecer acceso a llaves, directorios de usuario, configuración general del sistema ni archivos de la aplicación.
- El despliegue debe validar contenido y tamaño, escribir a un archivo temporal dentro del directorio permitido y reemplazar el destino de forma atómica. No ejecutar el contenido como comando en el servidor. nginx servirá el HTML al navegador, así que debe desplegarse contenido revisado. La publicación no modifica la configuración de nginx.

#### Auditoría y límites de ejecución

- Registrar actor, rol, servidor, herramienta/operación, ruta relativa normalizada o identificador de comando admitido, resultado, duración y correlación de solicitud. Registrar también denegaciones relevantes.
- No incluir token, credenciales, llave privada ni contenido completo de archivos en la auditoría. Sanear y acotar cualquier salida devuelta.
- Para ejecución remota, conservar límites estrictos de tiempo y salida (objetivo inicial: máximo 15 segundos y 64 KiB); cancelar y cerrar la sesión al excederlos. Para transferencias, aplicar el límite de 1 MiB indicado arriba.
- Hacer cumplir permisos y límites en el servicio de backend, no solo en las definiciones de herramientas MCP o en la interfaz.

### 4. Documentar, probar y verificar MCP/OpenCode

- Documentar las herramientas, su autorización, las rutas y comandos permitidos, los límites, la auditoría, la publicación y los bloqueos en la documentación del proyecto.
- Añadir pruebas enfocadas de autenticación MCP, roles/overrides, alcance por servidor, rechazo de comandos y rutas no permitidos, límites de tamaño/tiempo, auditoría, transferencia y despliegue atómico. Las pruebas remotas usarán fixtures locales, no el servidor autorizado.
- Verificar con el cliente MCP que el token existente permite únicamente las herramientas y operaciones autorizadas.
- Revisar la configuración de OpenCode y la disponibilidad de `INFRAOPS_MCP_URL` y `INFRAOPS_MCP_TOKEN` en el entorno de OpenCode, sin imprimir sus valores ni guardarlos en archivos versionados.
- **Bloqueo actual:** `INFRAOPS_MCP_URL` y `INFRAOPS_MCP_TOKEN` no están configuradas en OpenCode. La conexión de verificación MCP queda pendiente hasta configurar ambas mediante el mecanismo local autorizado.
- No modificar `.env`, `.local`, la base de datos, el host ni reglas de red durante este trabajo de planificación.

## Archivos involucrados

La lista identifica archivos existentes que se prevé revisar y, según los cambios de implementación, actualizar; los nombres de nuevos tests o módulos son propuestas. En la actualización local de la fase 1 se modificaron únicamente el HTML de demo, `AGENTS.md`, este plan y `CONTEXTO.md`; el resto son archivos previstos para fases posteriores.

| Área | Archivos |
|---|---|
| Artefacto de prueba externo | `C:\Users\Camilo Parra\AppData\Local\Temp\opencode\index.html` |
| Configuración de OpenCode a revisar | `opencode.json` |
| Contratos y permisos compartidos | `contracts/src/index.ts` |
| Controlador MCP | `backend/src/controllers/mcp-controller.ts` |
| Conectores y su interfaz | `backend/src/connectors/ssh-connector.ts`, `backend/src/interfaces/server-connector.ts`, `backend/src/connectors/index.ts` |
| Servicios y autorización | `backend/src/services/infrastructure-service.ts`, `backend/src/services/authorization-service.ts`, `backend/src/services/authentication-service.ts` |
| Configuración y composición del backend | `backend/src/config.ts`, `backend/src/app.ts`, `backend/src/types/domain.ts` |
| Panel, si se requiere mostrar o administrar estas capacidades | `frontend/src/pages/DashboardPages.tsx`; consultar y actualizar `REGLAS_DESARROLLO.md` si se cambian componentes, hooks o rutas |
| Pruebas | `backend/test/protocols.test.mjs`, `backend/test/panel.test.mjs`, `frontend/test/dev-proxy.test.mjs`; posible nuevo `backend/test/mcp-admin.test.mjs` |
| Registro y reglas del repositorio | `AGENTS.md`, `CONTEXTO.md` |
| Documentación | `README.md`, `MANUAL_USUARIO.md`, `REGLAS_DESARROLLO.md` |

Los archivos `.env`, `.local`, la base de datos y el host están expresamente fuera de los archivos a modificar. `frontend/index.html` pertenece a la aplicación InfraOps y no debe confundirse con el HTML de demo externo.

## Bloqueos y dependencias pendientes

1. La fase 2 se considera completada solo según el reporte del usuario; este agente no revalidó el host. No se harán conexiones remotas como parte de esta implementación local.
2. `INFRAOPS_MCP_URL` y `INFRAOPS_MCP_TOKEN` no están configuradas en el entorno de esta sesión. El cliente OpenCode y su conexión MCP quedan pendientes de configuración y verificación.
3. El perfil/registro InfraOps sigue apuntando a `3.133.88.36`, mientras que el host publicado es `18.223.131.86`. No usar MCP para operaciones remotas hasta que el usuario resuelva explícitamente esa discrepancia; el perfil/DB permanece intacto.
4. La cuenta SSH del destino necesita permiso de escritura en `/var/www/infraops-demo`; el servidor SFTP necesita `posix-rename@openssh.com` para publicar reemplazos atómicos. Los comandos de nginx que usan `sudo -n` necesitan reglas remotas limitadas a las operaciones enumeradas. No se comprobaron remotamente.
5. Si un host requiere keyboard-interactive/2FA, las operaciones actuales se rechazan. La interacción segura de desafío y continuación sigue pendiente; no se omite MFA ni se almacenan OTP.

## Criterios de aceptación

- El HTML demo es genérico, responsive, accesible, autocontenido y publicable; queda claramente separado del objetivo de administración MCP.
- nginx se instala solo en el servidor autorizado `prueba`; la página se valida local y públicamente después de que nginx escuche. Un fallo público posterior se reporta con evidencia y no se sortea mediante cambios de red.
- MCP lista únicamente servidores dentro del alcance y permite listar/leer, descargar, subir y desplegar solo las rutas permitidas en `prueba`.
- La ejecución remota se limita a Root/Admin con `servers:exec`, opera directamente sin segundo aprobador y rechaza cualquier comando o servidor fuera de las listas explícitas.
- Los límites de tamaño, tiempo y salida se aplican en backend; las operaciones y denegaciones quedan auditadas sin secretos ni contenido sensible.
- Las pruebas verifican tanto casos permitidos como rechazos, usando fixtures locales y sin conexiones a hosts o cuentas reales.
- La configuración OpenCode se revisa sin revelar valores; la verificación MCP se declara pendiente hasta configurar las dos variables bloqueadas.
- Documentación, pruebas y catálogo de desarrollo quedan coherentes con las herramientas entregadas; no se modifican `.env`, `.local`, la base de datos ni el host durante la preparación del plan.

## Registro de avance — 2026-12-06

### Objetivo

Histórico: completar únicamente la fase local 1, convirtiendo el HTML existente en una plantilla de prueba genérica, autocontenida, accesible y responsive, sin iniciar la instalación ni publicación en el servidor.

### Crítica del HTML anterior frente al diseño aprobado

El diseño anterior tenía una estética de terminal casi enteramente monoespaciada y una franja de estado “HTTP 200”, pero además fijaba el nombre del servidor, su IP, región, sistema operativo y software, y afirmaba que el servidor estaba en línea y la página publicada. Eso lo hacía específico, potencialmente revelador y contrario a que el HTML sea solo una prueba. Tampoco seguía la paleta ni la distribución escritorio/móvil aprobadas.

La nueva versión usa la paleta y fuentes locales aprobadas, una composición editorial de dos columnas que se apila en móvil, contenido estático genérico, estructura semántica, foco visible y ninguna solicitud externa. No muestra datos reales ni afirma que el servidor ya esté en línea.

### Estado y validación

- **Fase 1 local: completada.** Actualizado `C:\Users\Camilo Parra\AppData\Local\Temp\opencode\index.html`.
- Validación local: inspección estática de UTF-8, estructura semántica, estilos responsive, navegación por ancla, ausencia de recursos remotos y ausencia de la IP, nombre, región o estado real del servidor.
- **Fase 2: autorizada para ejecución.** El usuario confirmó que abrió TCP/80; la prueba pública `false` anterior ocurrió antes de instalar nginx y no permite concluir que la regla esté cerrada.
- Fases 3 y 4 no se ejecutaron. `INFRAOPS_MCP_URL` y `INFRAOPS_MCP_TOKEN` siguen pendientes de configuración en OpenCode.
- Archivos modificados en este avance: `C:\Users\Camilo Parra\AppData\Local\Temp\opencode\index.html`, `AGENTS.md`, `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.

### Intento autorizado de fase 2 — 2026-12-06

#### Objetivo

Inspeccionar por SSH el servidor `prueba` antes de instalar nginx o modificar archivos, y continuar únicamente si la conexión permite validar los sitios existentes y evitar sobrescribirlos.

#### Archivos involucrados

- En el servidor, solo si se logra acceso y tras inspección: `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo` y el enlace `/etc/nginx/sites-enabled/infraops-demo`.
- En el espacio de trabajo para este estado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.

#### Resultado

- El usuario confirmó TCP/80 abierto en el Security Group.
- El usuario reportó que la prueba pública dio `false` antes de instalar nginx, cuando no había listener. Este resultado no prueba que la regla esté cerrada.
- El cliente SSH disponible y la presencia local de la llave indicada se comprobaron sin leer ni imprimir la llave. La verificación de host mostró que el host ya está registrado.
- Comando SSH de inspección, ejecutado con autenticación por llave, `BatchMode=yes`, verificación estricta de host y timeout de 10 segundos: conexión a `ubuntu@3.133.88.36` expirada en TCP/22. No se alcanzó a ejecutar el comando remoto de solo lectura.
- No se inspeccionaron los vhosts del servidor; no se instalaron nginx, no se cargó el HTML, no se crearon ni modificaron archivos/configuración en el host, y no se hicieron más pruebas de red ni cambios del Security Group.
- Fase 2 queda bloqueada por el timeout SSH desde este entorno. Fases 3 y 4 no iniciadas. Reanudar solo cuando exista conectividad SSH autorizada; si nginx llega a quedar escuchando y la prueba pública falla, recoger evidencia y detenerse sin buscar bypass.

### Nueva autorización de fase 2 y verificación de fingerprint — 2026-12-06

#### Objetivo

Usar solo `18.223.131.86` para la fase 2, después de validar exactamente el fingerprint ECDSA indicado por el usuario. Mantener sin cambios el perfil/registro InfraOps y la base de datos que aún apuntan a `3.133.88.36`; no llamar MCP contra ese destino obsoleto.

#### Archivos involucrados

- Host, destinos previstos solo tras verificación: `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo` y `/etc/nginx/sites-enabled/infraops-demo`.
- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.

#### Resultado

- El usuario reporta TCP/22=True y TCP/80=True para `18.223.131.86`. La apertura no se modificó.
- La llave local indicada existe y las utilidades locales `ssh-keyscan` y `ssh-keygen` están disponibles; no se leyó ni imprimió la llave.
- Se ejecutó `ssh-keyscan -T 10 -t ecdsa 18.223.131.86` para obtener la clave pública ECDSA y compararla con `SHA256:Npznf4wDISsvE3q/QziisPf4vaWtjqeeJCn3+16kHWg`. No se recibió ninguna clave; el fingerprint no pudo verificarse.
- Por tanto, no se intentó autenticación SSH, no se ejecutaron comandos remotos, no se inspeccionaron nginx/sitios/symlinks y no se modificó ningún archivo o servicio del host.
- El perfil de la base de datos sigue apuntando a `3.133.88.36`; permanece sin cambios. No se utilizó token MCP.
- **Estado:** fase 2 bloqueada en la verificación de fingerprint. Fase 3 no iniciada. Reanudar únicamente después de obtener y confirmar el fingerprint exacto; si no coincide, detenerse sin aceptar el host.

### Diagnóstico de tipos de clave SSH — 2026-12-06

#### Objetivo

Consultar solo las claves de host SSH ED25519, RSA y ECDSA de la IP autorizada y comparar fingerprints exclusivamente con los dos valores confiables aportados por el usuario.

#### Archivos involucrados

- Host, sin cambios: `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo` y `/etc/nginx/sites-enabled/infraops-demo` eran destinos previstos, no inspeccionados ni escritos.
- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.

#### Resultado

- El usuario reporta TCP/22=True y TCP/80=True en `18.223.131.86`. El perfil/DB conserva `3.133.88.36` sin modificaciones y no se usó MCP.
- Comando de diagnóstico: `ssh-keyscan -T 10 -t ed25519,rsa,ecdsa 18.223.131.86`; terminó con código 1 y no produjo claves de host utilizables. No se obtuvo ningún fingerprint para comparar con `SHA256:Npznf4wDISsvE3q/QziisPf4vaWtjqeeJCn3+16kHWg` o `SHA256:dpY6NRo+XKNIYz6ETBljGkEpDttw2A6Ca3wtSqhtOU0`.
- No se creó `known_hosts` temporal porque no hubo clave con coincidencia confiable. No se autenticó por SSH ni se ejecutaron comandos remotos, inspeccionó nginx, modificó el host o publicó el HTML.
- **Estado:** fase 2 sigue bloqueada; detenerse sin aceptar ninguna clave. Fase 3 no iniciada.

### Comparación de claves confiables y verificación SSH estricta — 2026-12-06

#### Objetivo

Comparar los fingerprints de las claves públicas que el usuario obtuvo para `18.223.131.86` exclusivamente con los dos fingerprints previamente confiables y, solo ante una coincidencia, intentar inspección remota con `StrictHostKeyChecking=yes`.

#### Archivos involucrados

- Host, sin cambios: destinos previstos `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo` y `/etc/nginx/sites-enabled/infraops-demo`; no inspeccionados ni escritos.
- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.
- Archivo temporal de verificación local `known_hosts`: creado con las claves ECDSA y ED25519 coincidentes, usado solo para el intento estricto y eliminado tras el fallo.

#### Resultado

- Fingerprints calculados localmente desde las claves públicas proporcionadas: ECDSA `SHA256:Npznf4wDISsvE3q/QziisPf4vaWtjqeeJCn3+16kHWg` (coincidencia exacta); ED25519 `SHA256:dpY6NRo+XKNIYz6ETBljGkEpDttw2A6Ca3wtSqhtOU0` (coincidencia exacta); RSA `SHA256:gnf4BRsJDhY0dUJtKdINZWAfPtmnL3+XgQyYXtHNgP0` (sin coincidencia confiable).
- `ssh-keygen -lf` sobre las líneas públicas exactas confirmó esos tres fingerprints. `ssh-keygen -F 18.223.131.86 -f <known_hosts temporal>` encontró la entrada (código 0). `ssh -G` confirmó que `UserKnownHostsFile` y `GlobalKnownHostsFile` apuntaban al archivo temporal correcto, `StrictHostKeyChecking=yes`, los algoritmos `ecdsa-sha2-nistp256,ssh-ed25519` y hostname `18.223.131.86`; no se configuró `HostKeyAlias`.
- La única conexión SSH de esta etapa usó las claves coincidentes en `known_hosts` temporal, `StrictHostKeyChecking=yes` y solo algoritmos ECDSA/ED25519. OpenSSH indicó que no conoce una clave ECDSA para `18.223.131.86` y rechazó la verificación. Esto descarta un error local de formato, ruta u host alias; la clave ECDSA presentada por el extremo no coincidió con la entrada confiable. No se obtuvo el fingerprint de esa clave presentada.
- No se hizo una segunda conexión. No se autenticó con la llave de usuario ni se ejecutó el comando remoto. No se inspeccionó nginx, no se instalaron paquetes, no se publicó el HTML y no se cambió ningún archivo o servicio del host.
- No se autenticó con la llave de usuario ni se ejecutó el comando remoto. No se inspeccionó nginx, no se instalaron paquetes, no se publicó el HTML y no se cambió ningún archivo o servicio del host.
- El archivo `known_hosts` temporal se eliminó. No se modificaron el Security Group, el perfil InfraOps ni la base de datos; no se usó MCP.
- **Estado:** fase 2 bloqueada por fallo de verificación estricta del host; detenerse sin reintentar ni aceptar otra clave. Fase 3 no iniciada.

### Intento con ED25519 estricto — 2026-12-06

#### Objetivo

Verificar la clave ED25519 del usuario con `ssh-keygen -lf`, registrar exactamente esa clave para `18.223.131.86` en un `known_hosts` temporal y hacer una sola conexión de inspección con `BatchMode=yes` y `StrictHostKeyChecking=yes`.

#### Archivos involucrados

- Host, sin cambios: destinos previstos `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo` y `/etc/nginx/sites-enabled/infraops-demo`; no inspeccionados ni escritos.
- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.
- `known_hosts` temporal local: creado con la entrada ED25519 coincidente y eliminado tras el rechazo.

#### Resultado

- `ssh-keygen -lf` confirmó que la clave ED25519 proporcionada tiene fingerprint `SHA256:dpY6NRo+XKNIYz6ETBljGkEpDttw2A6Ca3wtSqhtOU0`, igual al confiable. `ssh-keygen -F 18.223.131.86 -f <archivo temporal>` encontró la entrada.
- `ssh -G` mostró el hostname `18.223.131.86`, `StrictHostKeyChecking=yes`, `HostKeyAlgorithms=ssh-ed25519` y los archivos temporales indicados para `UserKnownHostsFile`/`GlobalKnownHostsFile`.
- La única conexión de este intento falló con `No ED25519 host key is known for 18.223.131.86` / `Host key verification failed`. No se autenticó con la llave de usuario ni se ejecutó el comando de inspección. No se obtuvo el fingerprint presentado por la conexión local; no se determina si difiere del dato de depuración del usuario o si existe otra discrepancia en la ruta de conexión.
- No se inspeccionó ni modificó nginx, no se instaló ni publicó nada y no se cambió ningún archivo o servicio del host. El `known_hosts` temporal se eliminó.
- **Estado:** fase 2 bloqueada por rechazo de validación estricta incluso con algoritmo y entrada ED25519 verificados localmente. Sin más conexiones ni bypass. Fase 3 no iniciada.

### Nuevo intento con quoting indicado por el usuario — 2026-12-06

#### Objetivo

Repetir una única inspección SSH con la clave ED25519 cuyo fingerprint mostró el usuario, archivo `known_hosts` temporal correctamente citado, `BatchMode=yes` y `StrictHostKeyChecking=yes`.

#### Archivos involucrados

- Host, sin cambios: destinos previstos `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo` y `/etc/nginx/sites-enabled/infraops-demo`; no inspeccionados ni escritos.
- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.
- `known_hosts` temporal local: creado con la entrada ED25519 coincidente y eliminado tras el rechazo.

#### Resultado

- La llave de usuario y el HTML aprobado estuvieron disponibles localmente; no se leyó el contenido de la llave.
- `ssh-keygen -lf` confirmó `SHA256:dpY6NRo+XKNIYz6ETBljGkEpDttw2A6Ca3wtSqhtOU0`; `ssh-keygen -F` encontró la entrada para `18.223.131.86`. `ssh -G` confirmó `HostKeyAlgorithms=ssh-ed25519`, `StrictHostKeyChecking=yes` y ambas rutas `known_hosts` temporales, citadas con el formato indicado.
- La única conexión de este intento volvió a fallar con `No ED25519 host key is known for 18.223.131.86` y `Host key verification failed`. No se autenticó con la llave de usuario ni se ejecutó el comando de inspección. No se obtuvo la huella presentada en este entorno; no se determina por qué difiere del resultado de depuración del usuario.
- No se inspeccionó ni modificó nginx, no se instaló ni publicó nada, no se cambió ningún archivo o servicio del host y el archivo temporal se eliminó.
- **Estado:** fase 2 bloqueada; detenerse sin más conexiones ni bypass. No se tocó SG/firewall, perfil/DB (`3.133.88.36`) ni MCP. Fase 3 no iniciada.

### Acceso SSH confirmado desde PowerShell del usuario — 2026-12-06

#### Objetivo

Continuar la inspección de fase 2 únicamente si el mismo acceso SSH estricto funciona desde este entorno; si no, pedir al usuario la salida de una inspección remota de solo lectura ejecutada en su PowerShell.

#### Archivos involucrados

- Host, sin cambios: destinos previstos `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo` y `/etc/nginx/sites-enabled/infraops-demo`; no inspeccionados ni escritos.
- Espacio de trabajo actualizado: `PLAN_ADMINISTRACION_MCP.md` y `CONTEXTO.md`.
- `known_hosts` temporal local: creado con la entrada ED25519 verificada y eliminado tras el fallo.

#### Resultado

- El usuario reportó que su conexión desde PowerShell con la llave autorizada, fingerprint ED25519 y `StrictHostKeyChecking=yes` fue exitosa; `hostname` devolvió `ip-172-31-34-89`.
- En este entorno, la llave local y el HTML aprobado están disponibles; `ssh-keygen -lf` confirmó el fingerprint ED25519 y `ssh-keygen -F` encontró la entrada IP en el archivo temporal. `ssh -G` confirmó el quoting con espacios, `HostKeyAlgorithms=ssh-ed25519` y `StrictHostKeyChecking=yes`.
- La única conexión de este intento falló de nuevo con `No ED25519 host key is known for 18.223.131.86` / `Host key verification failed`. No se autenticó ni ejecutó el comando de inspección. Se eliminó el archivo temporal.
- No se inspeccionó nginx/webroot ni se modificó el host, perfil/DB, SG/firewall o MCP. Fase 3 no iniciada.
- **Siguiente paso:** el usuario puede ejecutar localmente el comando de inspección de solo lectura compartido en la respuesta; continuar la publicación únicamente tras revisar esa salida y confirmar que no hay vhost ni contenido en conflicto.

## Fases 2, 3 y 4 — estado reportado e implementación local — 2026-12-06

### Objetivo

Registrar la publicación fase 2 informada por el usuario y completar localmente herramientas MCP acotadas para listado/descarga/publicación de archivos y operaciones administrativas enumeradas. Las pruebas usan dobles y fixtures loopback; no se conecta al host real ni se ejecuta fase 3 remota.

### Fase 2: resultado reportado por el usuario

El usuario informó que publicó la plantilla en `18.223.131.86`, en la misma instancia autorizada para esta fase:

- nginx `1.28.3` activo; vhost por defecto intacto.
- Sitio dedicado en `/var/www/infraops-demo`; `nginx -t` exitoso.
- Respuesta HTTP 200 desde localhost y desde la dirección pública.
- Lectura del cuerpo como UTF-8 y marcador `Una página sencilla` confirmado.

Estos checks y cambios de host son **reporte del usuario**, no una conexión o verificación realizada por este agente. El usuario indicó que en el host quedaron `/var/www/infraops-demo/index.html` y la configuración dedicada `/etc/nginx/sites-available/infraops-demo` con su enlace en `/etc/nginx/sites-enabled/infraops-demo`. El usuario abrió TCP/80; no se cambió Security Group ni firewall. El registro/base de datos InfraOps continúa apuntando a `3.133.88.36`, permanece intacto y no se usó MCP contra ese registro.

### Implementación local

- `servers.list_files` y `servers.download_file`: `servers:read`, alcance por servidor, solo SSH y raíz fija `/var/www/infraops-demo`; solo archivos directos regulares, no ocultos ni symlinks. Listado limitado a 100 y descargas a 1 MiB (Base64 en la respuesta MCP).
- `servers.write_file` y `servers.deploy`: `servers:write`, solo `index.html`, UTF-8 y máximo 1 MiB. La publicación exige un documento HTML completo y usa archivo temporal exclusivo más extensión SFTP `posix-rename@openssh.com` para el reemplazo atómico. La cuenta SSH debe tener permiso de escritura en la raíz; no se usa `sudo` para transferencias. El backend no ejecuta el contenido como comando, pero nginx lo sirve al navegador: despliega solo contenido revisado.
- `servers.run_command`: comandos estructurados, sin shell/argumentos libres: `hostname`, `uptime`, `disk_usage`, `memory_usage`, `nginx_status`, `nginx_test`, `nginx_start`, `nginx_reload`, `nginx_restart`. Requiere rol Root o Admin y `servers:exec` explícitos; una excepción de permiso no habilita Operator/Reader. Las operaciones de ciclo de vida usan comandos `sudo -n systemctl` estáticos; no hay `stop`.
- El backend aplica tiempo SSH de 15 segundos, salida de 64 KiB, límites de transferencias y validación de nombres/raíz; el parser de peticiones MCP admite hasta 2 MiB de JSON con rate limit. Las operaciones y denegaciones registran actor, rol, servidor, operación, resultado, duración y correlation ID. La auditoría no guarda credenciales, tokens ni contenido de archivos.
- Se conserva la credencial ya cifrada de SSH. `keyboard-interactive`/MFA se rechaza explícitamente, sin solicitar, persistir ni reintentar OTP. La UX de pausa/continuación MFA queda pendiente. No se añadió almacenamiento de contraseña ni se modificó esquema o perfil.
- WinRM no admite estas operaciones de archivos/comandos; el servicio falla cerrado para un conector no SSH.
- La revisión de código quedó en backend MCP, sin cambios a DashboardPages/componentes/hooks/rutas; por ello no se actualizó el catálogo `REGLAS_DESARROLLO.md`.

### Archivos involucrados

Modificados en el espacio de trabajo:

- `backend/src/interfaces/server-connector.ts`
- `backend/src/connectors/ssh-connector.ts`
- `backend/src/services/infrastructure-service.ts`
- `backend/src/controllers/mcp-controller.ts`
- `backend/src/app.ts`
- `backend/test/admin-tools.test.mjs` (nuevo)
- `backend/test/panel.test.mjs`
- `backend/test/protocols.test.mjs`
- `README.md`
- `MANUAL_USUARIO.md`
- `PLAN_ADMINISTRACION_MCP.md`
- `CONTEXTO.md`

Host, según el reporte del usuario: `/var/www/infraops-demo/index.html`, `/etc/nginx/sites-available/infraops-demo` y `/etc/nginx/sites-enabled/infraops-demo`. No se alteró en esta implementación.

Revisados pero no modificados: `contracts/src/index.ts`, `backend/src/types/domain.ts`, conectores WinRM, configuración/permisos, `opencode.json`, `frontend/src/pages/DashboardPages.tsx` y `REGLAS_DESARROLLO.md`. `AGENTS.md` conserva la regla de registrar Objetivo y Archivos involucrados; no necesitó cambios en este avance. No se modificaron `.env`, `.local`, la base de datos, el perfil InfraOps, tokens, llaves, Security Group ni firewall. El HTML de prueba externo no se volvió a editar.

### Verificación y límites pendientes

- `pnpm typecheck` de todo el workspace pasó después de los cambios; también compilaron contratos y backend.
- Las pruebas dirigidas de servicios de administración, MCP/panel y protocolos SSH/OIDC pasaron: 13 aprobadas y 2 opcionales omitidas (OpenCode y navegador). Se usó `OPENSSL_BIN` local porque `openssl` no estaba en PATH.
- Las pruebas enfocadas cubren autorización y alcance, roles/overrides, comandos no permitidos, rutas no válidas, 1 MiB, auditoría sin secretos/contenido, listado/descarga/escritura/despliegue con conectores fixture, fingerprint SSH y rechazo keyboard-interactive/2FA.
- `opencode.json` ya referencia `{env:INFRAOPS_MCP_URL}` y `{env:INFRAOPS_MCP_TOKEN}` sin valores literales. Ninguna variable está configurada en el entorno de esta sesión; solo se comprobó su presencia booleana, sin leer valores. No se verificó conexión OpenCode.
- No se ha operado el servidor real con estas herramientas; antes se debe resolver explícitamente la diferencia entre el perfil/DB `3.133.88.36` y el host publicado `18.223.131.86`. El perfil/DB no se cambió. La escritura SSH requiere permisos de directorio y soporte de `posix-rename@openssh.com`; los comandos de nginx que usan `sudo -n` requieren permisos remotos exactos.
- **Estado:** fase 2 completada según reporte del usuario; implementación local de fases 3 y 4 realizada. La verificación OpenCode queda pendiente y no se inicia ninguna operación MCP remota.
