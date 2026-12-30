# Manual de usuario de InfraOps MCP

Para instancias EC2 y Azure Virtual Machines, abre **AWS y Azure** y sigue la [guía de nube](GUIA_NUBE.md). Explica los permisos, la importación y el encendido, apagado y reinicio con aprobación.

Para agregar una cuenta cloud mediante formulario, entra como Root o Admin con alcance general y pulsa **AWS y Azure → Añadir conexión**. Introduce nombre, proveedor, cuenta o suscripción, regiones y autenticación. Tras guardar, pulsa **Descubrir** e importa las instancias que vayas a administrar. Para un host por IP o DNS, utiliza **Servidores → Añadir servidor**.

InfraOps permite consultar servidores Linux y Windows, solicitar cambios en sus servicios y aprobarlos con otra persona autorizada. Este manual cubre el acceso al panel, las contraseñas, el inventario, los permisos y la conexión de un cliente de IA.

Para instalar o actualizar la aplicación, consulta el [README](../../README.md). El estado de la instalación y sus comprobaciones están en [CONTEXTO.md](../registros/CONTEXTO.md).

## Entrar al panel

Con Docker Compose, abre [https://localhost:8444](https://localhost:8444), o el puerto que hayas configurado. Si ejecutas el frontend y el backend por separado para desarrollo, abre [http://localhost:5173](http://localhost:5173). La instalación de tu empresa tendrá su propia dirección HTTPS.

El certificado de desarrollo de `localhost` es autofirmado. Si el navegador muestra un aviso, comprueba con quien administra la instalación que estás abriendo la dirección correcta.

### Cuenta corporativa

1. Pulsa **Continuar con SSO corporativo** cuando esté disponible.
2. Completa la autenticación en el proveedor de identidad de la empresa.
3. Al volver, el panel abrirá la página solicitada si tienes permiso para verla.

El proveedor corporativo administra la contraseña y sus métodos de recuperación. Los usuarios aparecen en el panel al iniciar sesión.

### Cuentas locales de pruebas

El formulario **Iniciar sesión local** está disponible cuando la instalación habilita cuentas locales en desarrollo o pruebas.

| Correo | Perfil inicial | Uso habitual |
| --- | --- | --- |
| `root@infraops.test` | Root | Administrar políticas y excepciones de permisos. |
| `admin@infraops.test` | Admin | Administrar servidores, usuarios y aprobaciones permitidas. |
| `operator@infraops.test` | Operator | Consultar hosts y solicitar cambios de servicio. |
| `reader@infraops.test` | Reader | Consultar inventario, métricas, servicios y conexión. |

Las cuatro cuentas de Compose usan una contraseña aleatoria generada durante la preparación. Desde la raíz del proyecto puedes consultarla en Bash:

```bash
docker compose --env-file compose.env exec app cat /run/infraops-runtime/local-test-password
```

La contraseña y la clave de cifrado de Compose se conservan en un volumen Docker local. En el desarrollo desde terminales, consulta `LOCAL_TEST_PASSWORD` en el archivo de entorno que usaste para sembrar los perfiles. Las identidades locales se rechazan en producción.

## Cambiar la contraseña

### Contraseña de las cuentas locales

Las cuatro cuentas locales comparten la contraseña de pruebas. Para rotarla en Compose, ejecuta:

```bash
docker compose --env-file compose.env run --rm seed sh backend/scripts/seed-compose.sh --rotate
```

Consulta la nueva contraseña con el comando de la sección anterior. Si ejecutas el backend desde una terminal, cambia `LOCAL_TEST_PASSWORD` en el archivo de entorno efectivo y ejecuta `pnpm db:seed` desde la raíz. Prisma conserva los nombres, roles, alcances y excepciones de las cuentas. El cambio surte efecto sin reiniciar el backend y conserva las sesiones y tokens emitidos.

### Iniciar, reiniciar o detener InfraOps local


Para el stack de Docker Compose, ejecuta estos comandos en Bash desde la raíz del proyecto:

| Qué quieres hacer | Comando | Resultado |
| --- | --- | --- |
| Iniciar o reconstruir | `docker compose --env-file compose.env up --build -d` | Construye la aplicación, aplica las migraciones e inicia PostgreSQL y el panel en `https://localhost:8444`. |
| Reiniciar solo el panel | `docker compose --env-file compose.env restart app` | Reinicia el contenedor del panel y deja PostgreSQL activo. |
| Ver el estado | `docker compose --env-file compose.env ps -a` | Muestra los contenedores activos y los servicios de preparación que ya terminaron. |
| Ver los registros | `docker compose --env-file compose.env logs -f app` | Sigue los registros del panel; Ctrl+C cierra solo la vista de registros. |
| Detener | `docker compose --env-file compose.env down` | Detiene los contenedores y conserva los volúmenes nombrados con datos y secretos. |

Si el puerto 8444 está ocupado, ejecuta `export INFRAOPS_PORT=18443` antes de `up` y usa `https://localhost:18443`. Compose publica el panel y PostgreSQL solo en la interfaz local. Para el flujo separado, consulta [Desarrollo local desde terminales](../../README.md#desarrollo-local-desde-terminales).

### Contraseña de SSO o del servidor remoto

Para SSO, utiliza el cambio o la recuperación de contraseña del proveedor de identidad de la empresa.

Para una cuenta SSH o WinRM, cambia primero la contraseña mediante la administración del servidor remoto. Después abre el host en InfraOps, pulsa **Editar servidor**, introduce sus credenciales actuales, guarda y utiliza **Comprobar conexión**. Editar el inventario actualiza las credenciales que InfraOps usa para conectarse al host.

## Identificar las pantallas

| Opción del menú | Qué puedes hacer |
| --- | --- |
| Resumen | Consultar el inventario y las solicitudes recientes de tu alcance. |
| Servidores | Registrar equipos, abrir su detalle y consultar su estado. |
| Aprobaciones | Revisar solicitudes de cambio y decidir las que tengas autorizadas. |
| Usuarios y roles | Consultar usuarios y configurar las políticas permitidas para tu cuenta. |
| Auditoría | Consultar eventos de acceso, políticas y operaciones. |
| Acceso MCP | Crear y revocar tus tokens personales para clientes de IA. |

El menú y los botones dependen de tus permisos. Un enlace directo sigue sujeto a las mismas comprobaciones.

### Tiempo real

La cabecera del panel muestra un indicador **Tiempo real**. Cuando está conectado (punto verde), las aprobaciones, trabajos, servidores, instancias cloud, usuarios y configuración se actualizan solos cuando otra persona o el worker realizan cambios; las operaciones también generan avisos locales. Si la red cae, el panel muestra **Reconectando** y vuelve a sincronizar al recuperar la conexión. El indicador **Sin tiempo real** aparece si la sesión expiró; vuelve a iniciar sesión para reconectar.

## Registrar y consultar servidores

### Añadir un equipo

Se requiere permiso de escritura y alcance sobre todos los servidores para registrar uno nuevo.

1. Abre **Servidores** y pulsa **Añadir servidor**.
2. Escribe un nombre visible y la IP o el nombre DNS del equipo remoto.
3. Selecciona Linux o Windows y revisa el puerto de conexión.
4. Introduce el usuario remoto y los datos de autenticación correspondientes.
5. Añade etiquetas separadas por comas si quieres identificar el entorno del equipo.
6. Pulsa **Guardar servidor**. Abre el detalle y pulsa **Comprobar conexión**.

Para Linux se usa SSH, con puerto inicial 22, contraseña o llave privada y huella del host en formato `SHA256:…`. Verifica la huella con quien administra ese equipo antes de registrarla. Si la llave privada está protegida, introduce también su passphrase.

Para Windows se usa WinRM con TLS en el puerto 5986 y contraseña. El host debe tener un certificado válido y la cuenta remota debe disponer de acceso por WinRM. La preparación de WinRM corresponde a la administración del servidor.

Las credenciales se guardan cifradas. Registrar el equipo lo incorpora al inventario. **Comprobar conexión** confirma que se puede autenticar y realizar una lectura mínima en ese momento.

### Consultar el estado

1. Pulsa el servidor en el inventario.
2. Revisa **Salud del servidor** para consultar CPU, memoria, disco y tiempo activo.
3. Revisa **Servicios** para ver los servicios devueltos por el host.
4. Usa **Actualizar salud** o **Actualizar servicios** para volver a consultar esos datos.

Las consultas se realizan al entrar o actualizar. La pantalla representa los datos obtenidos en esas consultas. Si una sección falla, puedes reintentar sin perder los resultados de las otras.

### Abrir la terminal SSH

Si tienes rol Root o Admin, permiso de terminal y acceso al servidor Linux, abre su detalle y pulsa **Comprobar conexión**. Cuando la comprobación sea correcta, pulsa **Abrir terminal**. La sesión utiliza el usuario remoto configurado en el inventario. Pulsa **Cerrar terminal** al terminar o sal de la página para desconectarte. La sesión también se cierra por inactividad o al llegar al límite de duración.

La terminal permite ejecutar comandos con los privilegios que tenga esa cuenta en el servidor remoto. InfraOps registra la apertura, el cierre y las denegaciones, sin guardar los comandos ni la salida. No está disponible para servidores Windows/WinRM ni para tokens MCP.

### Editar o eliminar un equipo

Con permiso de escritura, abre su detalle y pulsa **Editar servidor**. Vuelve a introducir las credenciales necesarias, porque el formulario de edición no recupera el secreto guardado. Guarda y comprueba la conexión.

**Eliminar servidor** retira el registro del inventario y sus solicitudes asociadas. Confirma que ya no necesitas consultar esas solicitudes antes de aceptar la eliminación. El host remoto sigue existiendo.

## Solicitar y aprobar cambios de servicio

### Solicitar una operación

1. Entra al detalle de un servidor autorizado.
2. Busca el servicio en **Servicios**.
3. Elige **Iniciar**, **Detener** o **Reiniciar** y pulsa **Solicitar**.
4. Abre **Aprobaciones** para seguir el resultado.

Una solicitud queda pendiente hasta que otra persona con permiso la revise. Un lector tiene acceso a las consultas y necesita otro perfil o una excepción autorizada para solicitar cambios.

### Decidir una solicitud

1. Entra con una cuenta autorizada distinta de la solicitante.
2. Abre **Aprobaciones** y comprueba el servidor, servicio, acción y solicitante. En **Archivos y permisos** aparecen las solicitudes de creación de carpetas, carpetas compartidas y cambios de permisos.
3. Pulsa **Aprobar** para ejecutar la operación o **Rechazar** para cerrarla. En archivos, la aprobación requiere `servers:files:write` para `create_folder` o `servers:shares:manage` para las demás operaciones.
4. Revisa el estado y el resultado. Una solicitud aprobada puede terminar como **Fallida** si el host o la cuenta remota impiden la ejecución.

| Estado | Significado |
| --- | --- |
| Pendiente | Espera una decisión. |
| Aprobada | La decisión permite ejecutar la operación. |
| Completada | El conector confirmó que la operación terminó correctamente. |
| Fallida | La ejecución encontró un error. Revisa el host antes de crear otra solicitud. |
| Rechazada | La persona revisora cerró la solicitud sin ejecutar el cambio. |

Para probar el flujo local, puedes solicitar con `operator@infraops.test` y revisar con `admin@infraops.test`. Ambos necesitan acceso al servidor correspondiente.

## Administrar usuarios y permisos

Los roles iniciales se muestran en la tabla de acceso de este manual. Cada usuario combina su rol con un alcance sobre servidores y, cuando corresponda, excepciones de permisos. Para el detalle del modelo de permisos, las protecciones y los ejemplos, consulta la [guía de permisos](GUIA_PERMISOS.md).

1. Abre **Usuarios y roles** con una cuenta autorizada.
2. Localiza la persona y revisa su origen, rol y alcance.
3. Selecciona el rol permitido para tu cuenta.
4. Marca **Todos los servidores** para dar alcance general, o desmárcalo y selecciona los servidores concretos. Con la casilla desmarcada y sin selección, el usuario queda sin acceso a hosts. Para seleccionar varias opciones en Linux, mantén pulsada Ctrl.
5. Pulsa **Guardar**.

Root administra las excepciones mediante el campo JSON del editor de políticas. Por ejemplo, `{"actions:request":false}` bloquea las solicitudes de cambio para esa persona. Comprueba los permisos concretos con la administración de la instalación antes de modificarlos.

Admin puede gestionar políticas dentro de su alcance. Las políticas de Root, la asignación del rol Root y las excepciones requieren Root. Los roles OIDC se vuelven a calcular desde los grupos corporativos al iniciar sesión, por lo que una asignación manual del rol puede cambiar en el siguiente acceso SSO.

### Agregar usuarios locales para probar aprobaciones

Con una cuenta que tenga `users:write` y el inicio de sesión local habilitado, abre **Usuarios y roles** y pulsa **Agregar usuario local**. Completa nombre visible, correo, rol, contraseña (mínimo 12 caracteres ASCII imprimibles), confirmación y el alcance de servidores; pulsa **Crear usuario**. La cuenta aparece en la tabla y puede iniciar sesión con correo y contraseña en otra ventana o navegador.

- Para probar una operación reversible solicita con un usuario `Operator` (o `Admin`) y aprueba con otra cuenta `Admin` o `Root`.
- Las operaciones críticas requieren dos aprobadores distintos: crea al menos dos cuentas `Admin` y pide la operación con una cuenta distinta; una cuenta no puede aprobar dos veces la misma solicitud.
- Un `Admin` sin alcance general solo puede crear usuarios con servidores dentro de su propio alcance; solo `Root` puede crear o asignar el rol `Root`.
- El correo no puede repetirse y la contraseña nunca se muestra ni se guarda en texto plano; el alta queda auditada como `user.local.created`.

## Conectar un cliente de IA

1. Abre **Acceso MCP**.
2. Copia la dirección del endpoint, que termina en `/mcp`.
3. Pulsa **Crear token** y escribe un nombre que identifique el cliente.
4. Copia el token cuando aparezca y guárdalo en tu gestor de secretos. El panel lo muestra una sola vez.
5. En el cliente MCP, configura el transporte HTTP remoto sobre HTTPS y la cabecera `Authorization: Bearer <token>` con tu token.
6. Consulta el inventario desde el cliente. Las herramientas aplicarán los permisos de la persona propietaria del token.

El cliente debe confiar en el certificado HTTPS de la instalación. Si no permite configurar un endpoint remoto o un bearer token, consulta las opciones compatibles de ese cliente.

Para OpenCode, usa la [guía de conexión en Bash](../../README.md#opencode). Te permite comprobar la conexión con un token personal y el certificado público de la instalación.

La IA puede listar servidores, consultar salud y servicios, solicitar una operación y consultar solicitudes. Las decisiones se toman desde el panel por otra persona autorizada. Para el catálogo completo de herramientas y casos de uso, consulta la [guía de operaciones MCP](GUIA_MCP_OPERACIONES.md).

Las herramientas de diagnóstico de solo lectura (`servers.system_info`, `servers.listening_ports`, `servers.find_port`, `servers.list_processes`, `servers.disk_usage`, `servers.tail_log`, `servers.search_logs`, `servers.log_sources`, `servers.list_system_users` y `servers.network_info`) requieren `servers:diagnostics:read` y alcance sobre el servidor. Funcionan con SSH y WinRM; `servers.list_processes` admite límite (25 por defecto, máximo 100), orden por CPU o memoria y filtro, `servers.tail_log` lee hasta 200 líneas de un servicio systemd, un archivo de log permitido o un registro de eventos de Windows (`Application`, `System` o `Security`) y admite filtros de nivel y fecha, y `servers.search_logs` busca un texto literal en las últimas líneas de esas mismas fuentes. Las operaciones y denegaciones quedan auditadas sin guardar la salida ni secretos.

Las herramientas de archivos y recursos compartidos requieren `servers:files:read` (`servers.list_directory`, `servers.read_text`, `servers.search_files`, `servers.get_permissions`, `servers.list_shares` y `servers.disk_usage` con ruta). Solo operan dentro de las raíces permitidas del servidor (`fileRoots`), rechazan `..` y enlaces simbólicos fuera de la raíz, limitan el texto a 64 KiB y bloquean archivos sensibles por nombre. `servers.create_folder` requiere `servers:files:write`; `servers.create_shared_folder` y `servers.set_permissions` requieren `servers:shares:manage`. Estas tres últimas crean una solicitud pendiente que otra persona debe aprobar en **Aprobaciones → Archivos y permisos**.

Un administrador con permisos `settings:manage` y `servers:write` puede ajustar las raíces permitidas de los servidores dentro de su alcance desde **Configuración → Carpetas permitidas**, sin volver a introducir credenciales. Dejar la lista vacía restablece las predeterminadas del sistema operativo; los cambios quedan auditados como `server.file_roots.updated`.

Las herramientas de inventario de solo lectura (`servers.list_certificates`, `servers.list_packages`, `servers.pending_updates`, `servers.list_firewall_rules`, `servers.list_scheduled_tasks`, `servers.reboot_required`, `servers.time_sync` y `servers.list_connections`) requieren `servers:inventory:read`; `audit.search` requiere `audit:read`; e `infra.overview` devuelve un resumen según los permisos efectivos del usuario.

Las herramientas de administración adicionales están limitadas al protocolo SSH y al alcance de la cuenta:

| Herramientas | Permiso | Alcance |
| --- | --- | --- |
| `servers.list_files`, `servers.download_file` | `servers:read` | Solo archivos regulares directamente bajo `/var/www/infraops-demo`; descargas de hasta 1 MiB. |
| `servers.write_file`, `servers.deploy` | `servers:write` | Solo `index.html`, UTF-8 y hasta 1 MiB. El despliegue valida que sea un documento HTML y lo reemplaza atómicamente. |
| `servers.run_command` | Root o Admin y `servers:exec` | Solo identificadores predefinidos de diagnóstico y de nginx; no admite comandos ni argumentos libres. |

El listado muestra hasta 100 archivos. Las transferencias rechazan rutas fuera de la raíz, archivos ocultos y enlaces simbólicos. El despliegue requiere que la cuenta SSH pueda escribir en esa raíz y que el servidor admita el reemplazo atómico SFTP de OpenSSH; no cambia la configuración de nginx ni ejecuta comandos con el contenido. nginx sí sirve el HTML al navegador, por lo que debes desplegar solo contenido revisado. Las operaciones y denegaciones relevantes quedan auditadas con su resultado y duración, sin registrar tokens, credenciales ni contenido del archivo.

La ejecución de comandos tiene un máximo de 15 segundos y 64 KiB de salida. Las operaciones `nginx_start`, `nginx_reload` y `nginx_restart` pueden necesitar permisos remotos `sudo -n` limitados a la operación exacta. La política no incluye detener nginx ni ejecutar shell arbitraria.

InfraOps usa las credenciales SSH ya cifradas en el inventario. Si un servidor exige `keyboard-interactive`, MFA o un OTP, InfraOps rechaza la conexión hasta que exista una experiencia segura de desafío y continuación. No almacena ni reintenta OTP y no omite el segundo factor. La verificación MCP/OpenCode sigue requiriendo que el administrador configure localmente la URL y el token del endpoint.

Para retirar un acceso, pulsa **Revocar** en el token correspondiente y confirma. El cliente deberá autenticarse con otro token para nuevas solicitudes. Si pierdes un token, emite otro y revoca el anterior.

## Consultar auditoría y cerrar sesión

En **Auditoría** puedes consultar la persona, el tipo de evento, el objetivo, los detalles y la fecha registrados. Esta pantalla ayuda a revisar cambios de políticas, operaciones y comprobaciones de conexión.

Para cerrar la sesión del panel, pulsa el botón de tu perfil en la parte inferior de la barra lateral. Los tokens MCP se administran por separado desde **Acceso MCP**.

## Resolver problemas habituales

| Situación | Qué hacer |
| --- | --- |
| Contraseña local incorrecta | Comprueba el correo y la contraseña de la instalación activa. Si cambiaste `LOCAL_TEST_PASSWORD` en el archivo de entorno, ejecuta `pnpm db:seed`. Para Compose, usa el comando de rotación de este manual. |
| No aparece el formulario local | Consulta si la instalación es de producción o tiene desactivadas las cuentas locales. Usa SSO cuando esté configurado. |
| SSO no aparece o falla | Pide al administrador que revise la configuración del proveedor y los permisos de tu identidad. |
| Sesión vencida | Inicia sesión de nuevo. El panel intentará volver a la ruta interna solicitada. |
| Acceso denegado | Pide que revisen tu rol, sus excepciones y el alcance del servidor. |
| Backend no disponible | Comprueba que la aplicación esté iniciada y utiliza el reintento del panel. |
| Falló Comprobar conexión | Revisa IP o DNS, puerto, conectividad y credenciales. Para SSH, confirma la huella. Para WinRM, confirma el certificado TLS y el acceso remoto. |
| No puedo aprobar mi solicitud | Pide la revisión a otra persona autorizada. |
| Operación fallida | Revisa el estado actual del servicio y los permisos de la cuenta remota antes de repetir la solicitud. |
| Token MCP rechazado | Revisa que sea un token vigente de esa instalación y que se use en `/mcp`. |

Al pedir ayuda, comparte el mensaje de error y la acción que intentabas realizar. Conserva contraseñas, llaves privadas y tokens en el gestor de secretos de tu empresa.
