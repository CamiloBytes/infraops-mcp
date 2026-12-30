# Guía de operaciones MCP de InfraOps

Esta guía explica cómo usar las herramientas MCP de InfraOps para diagnosticar y operar servidores Linux (SSH) y Windows (WinRM) desde un cliente compatible, qué permisos exige cada operación y cómo funcionan las allowlists, los límites y las aprobaciones. Para el modelo de permisos, consulta la [guía de permisos](GUIA_PERMISOS.md); para el uso general del panel, el [manual de usuario](MANUAL_USUARIO.md).

## Antes de empezar

1. En el panel abre **Acceso MCP** y crea un token personal. Copia el token cuando aparezca: no volverá a mostrarse.
2. Configura en el cliente MCP el endpoint `https://<instalación>/mcp` sobre HTTPS y la cabecera `Authorization: Bearer <token>`.
3. Las herramientas usan **los permisos efectivos y el alcance** de la persona dueña del token en cada llamada. Si sus permisos o alcance cambian, el token aplica los nuevos valores de inmediato.
4. Antes de operar sobre un servidor, llama a `servers.list` y usa su `id`.

Los tokens no otorgan permisos propios: para autorizar una operación se necesitan el permiso indicado en cada tabla y alcance sobre el servidor (`allowedServerIds`). Las operaciones de escritura de archivos y permisos **no se ejecutan directamente**: crean una solicitud pendiente que debe aprobar otra persona en el panel.

## Permisos y herramientas

| Permiso | Herramientas principales |
| --- | --- |
| `servers:read` | `servers.list`, `servers.list_files`, `servers.download_file` e `infra.overview` (inventario). |
| `servers:connect` | Comprobación de conexión desde el panel (GraphQL `checkServerConnection`); no es una herramienta MCP propia. |
| `servers:health` | `servers.health`. |
| `servers:write` / `servers:exec` | `servers.create_web_page`, `servers.create_iis_web_page`, `servers.write_file`, `servers.deploy` / `servers.run_command` (además Root/Admin para `run_command`). |
| `servers:diagnostics:read` | `servers.system_info`, `servers.listening_ports`, `servers.find_port`, `servers.list_processes`, `servers.disk_usage`, `servers.tail_log`, `servers.search_logs`, `servers.log_sources`, `servers.list_system_users`, `servers.network_info`, `servers.network_probe`, `servers.windows_event_export`, `servers.catalog_scripts` y `servers.run_catalog_script`. |
| `servers:files:read` | `servers.list_directory`, `servers.read_text`, `servers.search_files`, `servers.get_permissions`, `servers.list_shares`, `servers.web_roots` y `servers.disk_usage` con `path`. |
| `servers:files:write` | `servers.create_folder`, `servers.write_text_file`, `servers.copy_path`, `servers.move_path` y `servers.delete_path` (solicitud + aprobación). |
| `servers:shares:manage` | `servers.create_shared_folder` y `servers.set_permissions` (solicitud + aprobación). |
| `servers:inventory:read` | `servers.list_certificates`, `servers.list_packages`, `servers.pending_updates`, `servers.linux_ssh_config`, `servers.linux_web_inventory`, `servers.linux_system_inventory`, `servers.web_deploy_plan`, `servers.list_firewall_rules`, `servers.list_scheduled_tasks`, `servers.iis_inventory`, `servers.iis_publish_targets`, `servers.windows_details`, `servers.windows_features`, `servers.windows_volumes`, `servers.windows_hotfixes`, `servers.windows_firewall_policy`, `servers.windows_vss`, `servers.windows_sessions`, `servers.windows_network_profiles`, `servers.windows_local_users`, `servers.windows_update_compliance`, `servers.windows_disks`, `servers.windows_disk_quotas`, `servers.windows_certificates`, `servers.reboot_verification`, `servers.reboot_required`, `servers.time_sync` y `servers.list_connections`. |
| `services:read` | `services.list`. |
| `actions:request` / `actions:approve` | `services.request_action` / `actions.list` y seguimiento de aprobaciones. |
| `cloud:read` / `cloud:request` | `cloud.instances`, `cloud.refresh`, `cloud.actions` / `cloud.request_action`. |
| `audit:read` | `audit.search`. |

Las herramientas que no aparecen en esta tabla (`servers.list`, `services.request_action`, `cloud.*`, etc.) conservan la política descrita en el [manual de usuario](MANUAL_USUARIO.md) y la [guía de nube](GUIA_NUBE.md).

## Catálogo de herramientas

Las herramientas MCP se generan desde un registro único de capabilities (`backend/src/capabilities/registry.ts`) con su permiso, esquema de entrada y handler; MCP, REST y `InfrastructureService` comparten los mismos esquemas de validación (`backend/src/validation/inputs.ts`). Los conectores declaran capabilities explícitas (`ServerConnector.capabilities`) en lugar de métodos opcionales, y las llamadas autorizadas de diagnóstico, archivos, inventario y administración pasan por `ConnectorInvocation`.

### Inventario, salud y servicios

| Herramienta | Qué hace | Permiso y notas |
| --- | --- | --- |
| `servers.list` | Lista los servidores dentro del alcance del usuario. | `servers:read`. |
| `servers.health` | Consulta hostname, SO, uptime, carga, memoria y disco raíz. | `servers:health` + alcance; `servers.system_info` ofrece más detalle de CPU, kernel y arquitectura con `servers:diagnostics:read`. |
| `services.list` | Lista servicios del host con estado, descripción, arranque, habilitado y PID cuando está disponible. | `services:read` + alcance. |
| `services.request_action` | Crea una solicitud pendiente para iniciar, detener o reiniciar un servicio. | `actions:request`; otra persona la aprueba en el panel. |
| `operations.catalog` | Lista operaciones controladas enumeradas con riesgo, aprobación, `requiredApprovals`, `warnings`, `examples` y disponibilidad para el usuario. | `servers:read`; muestra `allowed` según `actions:request`. |
| `operations.catalog_integrity` | Devuelve el digest SHA-256 del catálogo y si coincide con `OPERATION_CATALOG_DIGEST`. | `servers:read`; el arranque falla si el digest fijado no coincide. |
| `operations.preview` | Calcula una vista previa dry-run (estado actual/solicitado, impacto, advertencias, aprobaciones requeridas, permisos, ventana y conflictos) sin crear la solicitud. | `actions:request`; misma validación que `operations.request`; también `POST /api/operations/preview`. |
| `runbooks.list` | Lista plantillas de runbook aprobadas y versionadas con pasos validados contra el catálogo advertencias e integridad SHA-256. | `servers:read`; `GET /api/operations/runbooks` expone lo mismo por REST. |
| `operations.list` | Lista solicitudes de operaciones controladas visibles para la cuenta. | `servers:read`; alcance y filtro por solicitante salvo `actions:approve`. |
| `operations.request` | Solicita una operación del catálogo con parámetros validados y plan preflight; queda pendiente. | `actions:request`; servidor compatible (Windows/WinRM o Linux/SSH) dentro del alcance. Acepta `breakGlass` solo para Root (auditado). |
| `operations.cancel` | Cancela una solicitud de operación pendiente o en cola propia o visible para un aprobador. | `servers:read` + alcance; solo estados `pending`/`queued`; audita `operation.cancelled`. |
| `operations.retry` | Crea una nueva solicitud pendiente clonando una operación fallida (mismos parámetros, justificación, ticket y break-glass). | `actions:request` + visibilidad; solo estado `failed`; audita `operation.retry.requested` y exige nueva aprobación. |
| `actions.list` | Lista las solicitudes de servicio visibles para el usuario. | Sin permiso especial; filtra por alcance y por solicitante salvo `actions:approve`. |

Ventanas de operación por REST: `GET /api/operations/windows` (con `servers:read`), `POST /api/operations/windows` y `DELETE /api/operations/windows/:id` (con `settings:manage`). En el panel se administran desde **Configuración → Ventanas de operación** (`/configuracion/ventanas`), donde se crean/eliminan ventanas globales o por servidor, se convierten las fechas locales del navegador a UTC y se muestra si están activas. También existen `operationWindows`, `createOperationWindow` y `deleteOperationWindow` en GraphQL. Cada ventana tiene `name`, `kind` (`maintenance` o `freeze`), `startsAt`, `endsAt` ISO UTC y `serverId` opcional (`null` = global). Validaciones: fin posterior a inicio y duración máxima 90 días.

- Un **congelamiento** (`freeze`) activo que aplique al servidor (global o específico) bloquea nuevas solicitudes y aprobaciones.
- Si existen **ventanas de mantenimiento** (`maintenance`) para el servidor o globales, las solicitudes y aprobaciones solo se permiten dentro de una ventana activa.
- La política se evalúa al solicitar y al aprobar. `breakGlass: true` omite la política y solo lo puede usar el rol **Root**; se audita `operation.break_glass.used` y el ticket obligatorio.

Las operaciones controladas también están disponibles por REST autenticado: `GET /api/operations/catalog`, `GET /api/operations`, `POST /api/operations`, `POST /api/operations/:id/approve`, `POST /api/operations/:id/reject`, `POST /api/operations/:id/cancel` y `POST /api/operations/:id/retry`, y por GraphQL (`operations`, `operation(id)`, `approveOperation`, `rejectOperation`, `cancelOperation`, `retryOperation`). En el panel, la página **Trabajos** (`/trabajos`) muestra el historial de operaciones con filtro por estado, contador de intentos, disponible desde, último error y detalle expandible del plan, parámetros redactados, resultado y evidencia `auditRef`. La página **Aprobaciones** muestra las operaciones controladas con su resumen y permite aprobarlas o rechazarlas cuando la cuenta tiene `actions:approve` y no es la solicitante, cancelar una solicitud propia pendiente o en cola, y reintentar una fallida creando una nueva solicitud pendiente. Cuando una operación crítica queda pendiente con aprobaciones parciales (por ejemplo 1/2) el panel muestra una alerta y un badge con las aprobaciones faltantes; el toast tras aprobar indica cuántas faltan en lugar de afirmar que ya se ejecutó. Cada operación guarda un plan (`before`/`requested`/resumen/`warnings`/`requiredApprovals`/`impact`), exige justificación y ticket obligatorios, aprobación de una persona distinta al solicitante, verifica el estado posterior y revierte el estado anterior si la ejecución/verificación falla; audita `operation.requested`, `operation.approval.recorded`, `operation.approved`, `operation.retry.requested`, `operation.retry.scheduled`, `operation.rejected`, `operation.cancelled`, `operation.succeeded` y `operation.failed`. Las operaciones `change_critical` exigen aprobación múltiple (`CRITICAL_OPERATION_APPROVALS`, 2 por defecto, rango 1-5): cada aprobador debe ser una persona distinta y no se puede aprobar dos veces con la misma cuenta; la operación pasa a `queued` al alcanzar `requiredApprovals`. El resultado de éxito o fallo incluye `auditRef` (`operation:<id>`). El catálogo se publica con su digest SHA-256 en `GET /api/operations/catalog` (`integrity`); si `OPERATION_CATALOG_DIGEST` está definido, el servidor no arranca cuando el digest no coincide. `NOTIFICATION_WEBHOOK_URLS` (lista separada por comas o espacios, máximo 10) envía eventos JSON best-effort (`operation.requested`, `operation.approval.recorded`, `operation.approved`, `operation.succeeded`, `operation.failed`, etc.) con timeout de 5 s, sin bloquear la operación si el receptor falla y sin incluir parámetros ni secretos. Las solicitudes concurrentes sobre el mismo `target` en estado `pending`/`queued`/`running` se rechazan con «Ya existe una operación activa sobre el mismo recurso».

Al aprobar, la operación pasa a `queued` y un worker persistente la toma con `FOR UPDATE SKIP LOCKED` mediante el module `backend/src/operations/queue.ts` (el repositorio Prisma solo expone primitivas transaccionales). Estados visibles: `pending` → `queued` → `running` → `succeeded`/`failed` (o `rejected`/`cancelled`). Solo puede haber una operación `running` por servidor (índice único parcial + advisory lock), mientras que varias solicitudes del mismo servidor pueden esperar en cola. Si un worker se interrumpe, la operación con lease vencido se recupera y reintenta hasta `maxAttempts` del catálogo con backoff exponencial; si los reintentos se agotan, queda `failed`. El worker renueva el lease cada tercio del `OPERATION_LEASE_TIMEOUT_MS` (mínimo 1 s) mientras ejecuta. Los fallos confirmados de una ejecución con rollback no se reintentan automáticamente para evitar efectos duplicados. Variables: `OPERATION_WORKER_CONCURRENCY` (2 por defecto), `OPERATION_WORKER_POLL_MS` (500), `OPERATION_LEASE_TIMEOUT_MS` (120000), `OPERATION_RETRY_BACKOFF_MS` (5000) y `OPERATION_MAX_RETRY_BACKOFF_MS` (60000).

Operaciones incluidas en el catálogo:

- Windows/WinRM: `windows.service.control` (start/stop/restart; bloquea servicios críticos del sistema), `windows.process.terminate` (termina un proceso por PID verificando nombre; riesgo crítico, sin rollback y bloquea procesos del sistema), `windows.update.install` (descarga e instala actualizaciones pendientes de Windows Update/WSUS por lista de KB; riesgo crítico, sin rollback, puede requerir reinicio y timeout de 15 min), `windows.service.set_start_mode` (automatic/manual/disabled), `windows.firewall.rule.set_enabled`, `windows.firewall.rule.create` (crea regla estructurada y elimina la creada si falla la verificación), `windows.firewall.rule.update` (modifica `action` y/o `profile` con snapshot y rollback; no permite cambiar a bloqueo reglas que cubran puertos críticos), `windows.firewall.rule.delete` (guarda snapshot y recrea la regla si falla la eliminación; bloquea eliminar reglas críticas de acceso), `windows.firewall.profile.set_enabled` (habilita/deshabilita un perfil Domain/Private/Public con snapshot y rollback; bloquea deshabilitar el último perfil habilitado), `windows.firewall.profile.set_defaults` (acciones por defecto de entrada/salida con snapshot y rollback; no permite abrir todo el tráfico entrante), `windows.firewall.profile.set_logging` (logBlocked/logAllowed/logMaxSizeKilobytes con snapshot y rollback), `windows.network_profile.set_category` (cambia una interfaz entre Private/Public con snapshot y rollback; bloquea perfiles de dominio), `windows.update.install_by_category` (instala pendientes de la categoría canónica `security`, `critical` o `definition`; exige que quepan en `maxUpdates` 1-20, riesgo crítico sin rollback y timeout de 15 min), `windows.volume.extend` (extiende una partición a un tamaño objetivo en GB validando tamaño actual y máximo soportado; crítico sin rollback), `windows.certificate.import` (importa PFX base64 con contraseña cifrada en reposo en `LocalMachine\My`, valida huella y elimina en rollback) y `windows.certificate.delete` (elimina por huella con riesgo crítico y sin rollback), `windows.iis.app_pool.set_start_mode` (`ondemand`/`alwaysrunning` reversible), `windows.iis.binding.add`/`windows.iis.binding.remove` (bindings HTTP/HTTPS con host, certificado obligatorio en HTTPS, bloqueo de puertos críticos y rollback), `windows.scheduled_task.set_enabled`, `windows.scheduled_task.create`/`windows.scheduled_task.update` (registran tarea como SYSTEM con trigger `startup` o `daily` y ejecutable `.exe` absoluto validado; sin shells/scripting; snapshot XML para rollback), `windows.scheduled_task.delete` (snapshot XML y restauración), `windows.scheduled_task.run` (ejecuta ahora una tarea habilitada; riesgo crítico y sin rollback automático), `windows.power.control` (programa reinicio o apagado con aviso de 30–3600 s en tarea reservada `\InfraOps\PowerAction`, exige aprobación crítica, verifica la tarea y la cancela en rollback), `windows.registry.set_value` (cambia solo valores DWORD 0/1 de la allowlist `ClearPageFileAtShutdown`, `LimitBlankPasswordUse` o `RestrictNullSessAccess`, con snapshot y rollback; sin rutas arbitrarias), `windows.local_group.member.add`/`windows.local_group.member.remove` (solo `Remote Desktop Users` y `Remote Management Users`, resueltos por SID), `windows.local_user.set_enabled` (bloquea cuentas integradas protegidas), `windows.local_user.create` (crea cuenta con contraseña de 12–128 ASCII imprimibles cifrada en reposo y descripción opcional de hasta 48 caracteres; elimina la cuenta creada en rollback), `windows.local_user.set_password` (cambia contraseña cifrada en reposo, riesgo crítico sin rollback y bloquea la cuenta del conector de gestión), `windows.local_user.set_description` (snapshot y rollback de la descripción) y `windows.local_user.delete` (riesgo crítico sin rollback; bloquea cuentas protegidas y la cuenta del conector de gestión), `windows.rdp.set_enabled` (solo la clave allowlist `fDenyTSConnections`, riesgo crítico), `windows.iis.site.set_state`, `windows.iis.app_pool.set_state` (iniciar/detener sitios y pools IIS existentes con verificación y rollback) y `windows.iis.app_pool.recycle` (recicla un pool iniciado; riesgo crítico y sin rollback automático).
- Linux/SSH: `linux.sysctl.set` (allowlist de claves con rangos numéricos validados), `linux.systemd.unit.set_enabled` (enable/disable), `linux.systemd.unit.set_active` (start/stop/restart/reload), `linux.firewall.port.allow` y `linux.firewall.port.remove` (reglas entrantes TCP/UDP en `ufw` o `firewalld`; detectan el backend activo, exigen el firewall activo, bloquean eliminar el permiso del puerto SSH `server.port` o 22, verifican el estado posterior y revierten si falla). Los comandos SSH son fijos, validan los parámetros y no aceptan shell libre. Para gestionar reglas, el usuario SSH necesita `sudo -n` acotado para `ufw status`/`ufw status numbered`/`ufw allow`/`ufw delete allow` o `firewall-cmd --state`/`--list-all`/`--permanent --query-port`/`--permanent --add-port`/`--permanent --remove-port`/`--reload`; `servers.list_firewall_rules` también usa `sudo -n` para `ufw status numbered`, `firewall-cmd --list-all`, `nft list ruleset` o `iptables -S` según el backend. Ejemplo de entrada en `/etc/sudoers.d/infraops-ufw` (ajusta el usuario y la ruta de `command -v ufw`): `cparra ALL=(root) NOPASSWD: /usr/sbin/ufw status, /usr/sbin/ufw status *, /usr/sbin/ufw allow *, /usr/sbin/ufw delete allow *`.
- Paquetes y parches Linux (bloque 3C): `linux.package.install` instala un paquete de la allowlist (lista integrada `acl`, `apache2`, `apparmor-utils`, `caddy`, `curl`, `git`, `haproxy`, `htop`, `jq`, `nginx`, `tmux`, `tree`, `unzip`, `vim`, `wget`, `zip` ampliable con `LINUX_PACKAGE_ALLOWLIST`) con verificación y rollback que desinstala si falla; `linux.package.remove` desinstala un paquete de la allowlist (riesgo crítico, sin rollback); `linux.package.update_security` aplica solo actualizaciones de seguridad pendientes (`apt`, `dnf`, `yum` o `zypper`; riesgo crítico, sin rollback, timeout 900 s); `linux.package.clean_cache` limpia la caché local si tiene archivos. El conector SSH detecta el gestor (`apt-get`, `dnf`, `yum`, `zypper`), usa comandos fijos con nombres de paquete validados y `sudo -n`, y exige `sudoers` acotado para `apt-get`/`dnf`/`yum`/`zypper` (por ejemplo `cparra ALL=(root) NOPASSWD: /usr/bin/apt-get -y install *, /usr/bin/apt-get -y remove *, /usr/bin/apt-get -y clean, /usr/bin/apt-get -y --only-upgrade install *`, ajustando la ruta de `command -v apt-get`). Los repositorios siguen siendo configuración administrada del servidor: las operaciones solo usan los repositorios ya configurados y verificados por el gestor de paquetes.
- Usuarios, grupos y acceso SSH Linux (bloque 3D): `linux.user.create` crea una cuenta local sin contraseña (bloqueada para contraseña) con shell de allowlist y home opcional, y la elimina en rollback; `linux.user.delete` elimina cuentas normales (UID >= 1000) con riesgo crítico y sin rollback; `linux.user.set_locked` bloquea/desbloquea contraseña con `passwd -l/-u`; `linux.user.set_shell` cambia el shell a `/bin/bash`, `/bin/sh`, `/usr/sbin/nologin` o `/sbin/nologin`; `linux.group.create`/`linux.group.delete` crean/eliminan grupos locales; `linux.group.member.add`/`linux.group.member.remove` agregan/quitan miembros con `gpasswd` solo en grupos no críticos (GID >= 1000); `linux.ssh.directive.set` cambia directivas allowlist de OpenSSH en `/etc/ssh/sshd_config.d/99-infraops-<directiva>.conf` (riesgo crítico, 2 aprobaciones), valida con `sshd -t`, recarga `ssh`/`sshd`, verifica con `sshd -T` y revierte el drop-in en rollback. Nunca permite operar sobre `root`, cuentas del sistema (`UID < 1000`), la cuenta del conector SSH ni grupos del sistema; bloquea desactivar la autenticación usada por el conector y restringir root si el conector usa root. `servers.linux_ssh_config` (`servers:inventory:read`) devuelve la configuración efectiva allowlist de OpenSSH y las huellas de llaves de host. Ampliación 3D: `linux.ssh.authorized_key.add` y `linux.ssh.authorized_key.remove` agregan/quitan llaves públicas SSH en `authorized_keys` de usuarios normales mediante el helper root `/usr/local/sbin/infraops-access-helper ssh-key <state|add|remove> <usuario> <llave_base64>` (crea `.ssh` 700 y archivo 600 con propietario correcto, valida usuario UID>=1000, bloquea root/sistema/conector); `linux.sudoers.template.set` aplica o quita plantillas aprobadas (`service_status`: `systemctl status`; `service_reload`: `systemctl reload`; `log_readonly`: `journalctl`) para grupos no críticos en `/etc/sudoers.d/infraops-<plantilla>-<grupo>`, validadas con `visudo -cf` antes de instalar y con rollback. Sudoers mínimo adicional (ajusta rutas con `command -v`): `/usr/sbin/useradd *`, `/usr/sbin/userdel *`, `/usr/sbin/usermod *`, `/usr/bin/passwd -S *`, `/usr/bin/passwd -l *`, `/usr/bin/passwd -u *`, `/usr/sbin/groupadd *`, `/usr/sbin/groupdel *`, `/usr/bin/gpasswd *`, `/usr/sbin/sshd -T`, `/usr/sbin/sshd -t`, `/usr/bin/systemctl reload ssh`, `/usr/bin/systemctl reload sshd`, `/usr/local/sbin/infraops-access-helper *`, y las rutas exactas de los 8 drop-ins para `cat`, `tee` y `rm -f` (`/etc/ssh/sshd_config.d/99-infraops-<directiva>.conf` para `permitrootlogin`, `passwordauthentication`, `pubkeyauthentication`, `permitemptypasswords`, `x11forwarding`, `maxauthtries`, `clientaliveinterval` y `clientalivecountmax`; sudo no permite comodines dentro de rutas de argumentos). Energía controlada Linux: `linux.power.schedule` (crítica, 2 aprobaciones, rollback cancela el temporizador) programa reinicio o apagado diferido de 30 a 3600 segundos mediante el helper root `/usr/local/sbin/infraops-power-helper schedule <restart|shutdown> <segundos>` usando un timer transitorio de systemd (`infraops-power.timer`) que ejecuta `systemctl reboot` o `poweroff`; `linux.power.cancel` cancela el temporizador y exige que exista uno activo; `servers.reboot_verification` confirma el retorno comparando `since` con `bootTime` del inventario Linux o `lastBootAt` de Windows. Sudoers adicional: `/usr/local/sbin/infraops-power-helper *`. Seguridad Linux (SELinux/AppArmor): `servers.linux_security_inventory` (`servers:inventory:read`, `supported=false` en Windows) devuelve estado/modo/política y booleanos allowlist de SELinux, y disponibilidad/estado/perfiles de AppArmor. `linux.selinux.mode.set` (crítica, 2 aprobaciones, rollback) cambia entre `enforcing` y `permissive` con `setenforce` verificado; `linux.selinux.boolean.set` (crítica, 2 aprobaciones, rollback) activa/desactiva booleanos allowlist con `setsebool -P` (`httpd_can_network_connect`, `httpd_can_network_relay`, `httpd_read_user_content`, `httpd_enable_homedirs`, `httpd_use_nfs`, `httpd_use_cifs`, `ssh_sysadm_login`, `ftpd_full_access`, `samba_export_all_ro`, `samba_export_all_rw`, `nfs_export_all_ro`, `nfs_export_all_rw`, `use_nfs_home_dirs`, `use_samba_home_dirs`); `linux.apparmor.profile.set_mode` (crítica, 2 aprobaciones, rollback) cambia un perfil existente entre `enforce` y `complain`. Todos usan el helper root `/usr/local/sbin/infraops-security-helper` (`inventory`, `selinux-mode-state|set`, `selinux-boolean-state|set`, `apparmor-profile-state|set`) y su preflight rechaza SELinux deshabilitado o perfiles inexistentes. El preflight de `linux.apparmor.profile.set_mode` exige `aa-enforce` y `aa-complain` (paquete `apparmor-utils`, incluido en la allowlist integrada de `linux.package.install`); si faltan, rechaza la solicitud antes de pedir aprobaciones. `servers.linux_security_inventory` informa `apparmor.manageable`. Sudoers adicional: `/usr/local/sbin/infraops-security-helper *`. Archivos y permisos Linux (bloque 2.5): `servers.linux_quota_inventory` y `servers.linux_shares_inventory` (`servers:inventory:read`, `supported=false` en Windows) listan cuotas y recursos Samba/NFS administrados; `linux.file.acl.set` (crítica, 2 aprobaciones, rollback con snapshot `getfacl`) aplica entradas ACL POSIX `user|group` con permisos `rwx` a rutas dentro de `fileRoots` y `linux.file.acl.remove` (crítica, 2 aprobaciones, rollback con snapshot) quita entradas ACL por usuario/grupo; `linux.quota.set` (crítica) fija `softKb`/`hardKb` en filesystems con cuotas habilitadas; `linux.nfs.export.set` (crítica) publica/retira `/etc/exports.d/infraops-<nombre>.exports` con `exportfs -ra`; `linux.samba.share.set` (crítica) publica/retira recursos en `/etc/samba/infraops-shares.conf` (incluido desde `smb.conf`), valida con `testparm -s` y recarga `smbd`. Las operaciones usan el helper root `/usr/local/sbin/infraops-fs-helper` (`acl-state|set|remove|restore`, `quota-*`, `nfs-*`, `samba-*`, `shares-inventory`) y el preflight rechaza herramientas no disponibles (ACL requiere paquete `acl`, incluido en la allowlist de paquetes; cuotas requieren `repquota`/`setquota` y opciones `usrquota`/`grpquota`; NFS requiere `exportfs`/servicio activo; Samba requiere `testparm`/`smb.conf`). Sudoers adicional: `/usr/local/sbin/infraops-fs-helper *`.
- Servicios web y proxies Linux (bloque 3E): `linux.web.service.reload` valida la configuración de `nginx`, `apache2`, `httpd`, `haproxy` o `caddy` (`nginx -t`, `apache2ctl configtest`, `httpd -t`, `haproxy -c -f /etc/haproxy/haproxy.cfg`, `caddy validate --config /etc/caddy/Caddyfile`), recarga o reinicia con `systemctl`, verifica que siga activo y con configuración válida y revierte con `restart` si falla; `linux.web.site.set_enabled` habilita o deshabilita sitios existentes en `sites-available` de `nginx` (helper) o `apache2` (`a2ensite`/`a2dissite`), valida con la prueba de configuración, recarga y revierte si falla; `linux.web.service.prepare` prepara automáticamente Apache/HAProxy/Caddy en un puerto (y nginx en 80) mediante el helper root `/usr/local/sbin/infraops-web-engine prepare <motor> <puerto>`, que ajusta el puerto, deshabilita el sitio por defecto de Apache, valida la configuración y reinicia el servicio (crítica, 2 aprobaciones); `linux.web.site.create` crea un vhost desde plantilla controlada para nginx/Apache (puerto, `serverName`, `documentRoot` dentro de `fileRoots`), lo habilita, valida con la herramienta del servidor, recarga y elimina en rollback si falla; `linux.web.site.delete` elimina el vhost y su enlace (crítica, sin rollback). Los helpers root-owned `/usr/local/sbin/infraops-nginx-site` (enable/disable) y `/usr/local/sbin/infraops-web-site` (create/remove) evitan comodines en rutas de `sudoers`. `servers.linux_web_inventory` (`servers:inventory:read`) devuelve estado/versión/prueba de configuración de los servicios detectados y sitios nginx/Apache. La gestión de sitios nginx usa el helper root-owned `/usr/local/sbin/infraops-nginx-site enable|disable <sitio>` (valida el nombre y crea/elimina el symlink en `sites-enabled`), porque `sudo-rs` no permite comodines dentro de rutas; se invoca con `sudo -n /usr/local/sbin/infraops-nginx-site enable *`/`disable *`. Sudoers mínimo: `/usr/sbin/nginx -t`, `/usr/bin/systemctl reload|restart nginx`, `/usr/local/sbin/infraops-nginx-site enable *`, `/usr/local/sbin/infraops-nginx-site disable *`, `/usr/local/sbin/infraops-web-site create *`, `/usr/local/sbin/infraops-web-site remove *`, `/usr/local/sbin/infraops-web-engine prepare *` y equivalentes para `apache2`/`apachectl`/`a2ensite`/`a2dissite`/`httpd`/`haproxy`/`caddy` según los servicios instalados (ajusta rutas con `command -v`). 
- Bloque 2AX: `windows.volume.create` crea y formatea una partición nueva (NTFS/ReFS) en un disco autorizado con validación de letra reservada, existencia del disco y espacio libre, sin rollback automático. `windows.restore_point.create` crea un punto de restauración con `Checkpoint-Computer` y verifica su presencia por descripción; su preflight exige System Restore disponible y Windows cliente (`Win32_OperatingSystem.ProductType = 1`), por lo que rechaza Windows Server antes de crear la solicitud. Ambas son críticas y requieren aprobaciones distintas.

`windows.service.control` espera hasta ~6 s (24 lecturas cada 250 ms) si el servicio queda en un estado transitorio como `Start Pending` o `Stop Pending` antes de verificar el estado final. Los resultados de éxito y fallo son estructurados (`status`, `summary`, `changes`, `before/requested/observed`, `verified`, `auditRef`, `truncated`); los fallos incluyen además `errorDetail` saneado sin secretos. La salida se limita a `maxOutputBytes` (16 KiB por defecto, configurable por operación entre 512 B y 256 KiB); si se excede, se conserva la evidencia mínima con `truncated: true` y `outputLimitBytes`. El catálogo expone también `idempotent` (las operaciones con efecto repetible como `windows.scheduled_task.run` y `windows.iis.app_pool.recycle` lo declaran `false`). Cada operación declara `timeoutMs` en el catálogo y el motor aplica un timeout duro; `OPERATION_TIMEOUT_MS` es un techo global opcional sin valor por defecto (si se define, limita todas las operaciones). `windows.update.install` declara 15 minutos y el worker renueva el lease mientras ejecuta para no ser reclamada por otro worker. Solo puede haber una operación aprobada/en ejecución por servidor; las demás solicitudes pendientes deben esperar o reciben un error claro al intentar aprobarse mientras exista otra activa.

El catálogo expone `paramsSchema` (JSON Schema generado desde Zod) para que el panel, en el detalle de cada servidor, muestre solo las operaciones compatibles con su SO/conector y genere dinámicamente los campos del formulario de solicitud. El formulario permite pulsar **Vista previa** antes de solicitar (estado actual/solicitado, impacto, advertencias y rollback); el detalle de cada servidor muestra además un **Historial de cambios** con estado, aprobaciones, evidencia `auditRef` y resultado. Los campos `array` (por ejemplo `kbArticleIds` de `windows.update.install`) se capturan como lista de valores separados por coma, espacio o salto de línea y se envían como array al backend; los campos numéricos (`delaySeconds` de `windows.power.control`) se validan con sus límites y default. Toda solicitud exige `justification` (obligatoria, máximo 500 caracteres) y `ticket` (obligatorio, máximo 100 caracteres, `[A-Za-z0-9_.\/-]`) por REST, MCP y panel; se guardan en la solicitud, se muestran en **Aprobaciones** y el ticket queda en la auditoría de `operation.requested`. La solicitud queda pendiente en **Aprobaciones** para otra persona.

Las ventanas de mantenimiento y congelamiento viven en `operation_windows`; se crean/eliminan con `settings:manage` y se auditan como `operation.window.created`/`operation.window.deleted`. La política se evalúa en solicitud y aprobación usando fechas UTC; un congelamiento activo prevalece sobre mantenimiento. `breakGlass` está reservado al rol Root y se registra en `operation.break_glass.used`. Los `approved` históricos pasaron a `queued`.

### Diagnóstico de solo lectura

| Herramienta | Qué hace | Permiso y límites |
| --- | --- | --- |
| `servers.system_info` | Hostname, SO, kernel, arquitectura, uptime, carga, CPU y memoria. | `servers:diagnostics:read`. |
| `servers.listening_ports` | Puertos TCP en escucha con proceso y PID si están disponibles. | `servers:diagnostics:read`; máximo 200. |
| `servers.find_port` | Proceso, PID, usuario, comando y directorio de trabajo de un puerto TCP (`port` obligatorio). | `servers:diagnostics:read`; `port` entre 1 y 65535. |
| `servers.list_processes` | Top de procesos por CPU o memoria, con filtro opcional por nombre, comando o usuario. | `servers:diagnostics:read`; `limit` 25 por defecto, máximo 100; `sortBy` `cpu` o `memory`. |
| `servers.disk_usage` | Sin `path` devuelve los sistemas de archivos; con `path` devuelve el tamaño acotado de una carpeta permitida. | Sistemas de archivos: `servers:diagnostics:read`; con `path`: `servers:files:read` y ruta dentro de `fileRoots`. |
| `servers.tail_log` | Últimas líneas de un log permitido. Linux: `unit` (systemd) o `path` de la allowlist; Windows: `logName` (`Application`, `System`, `Security`). | `servers:diagnostics:read`; máximo 200 líneas, 50 por defecto; `level` y `since` solo para `unit` o `logName`. |
| `servers.search_logs` | Busca un texto literal (sin distinguir mayúsculas) en las últimas líneas de un log permitido y devuelve coincidencias con número de línea. | `servers:diagnostics:read`; `pattern` 1–100 caracteres, `lines` máximo 2000, `maxMatches` máximo 100. |
| `servers.log_sources` | Lista archivos de log permitidos y servicios systemd activos (Linux) o registros de eventos disponibles (Windows). | `servers:diagnostics:read`. |
| `servers.list_system_users` | Usuarios y grupos del sistema operativo, no cuentas de InfraOps. | `servers:diagnostics:read`; máximo 200. |
| `servers.network_info` | Interfaces, rutas y servidores DNS. | `servers:diagnostics:read`. |
| `servers.network_probe` | Ping acotado (3 intentos), resolución DNS, conexión TCP a un puerto concreto o traceroute controlado (máximo 15 saltos y 20 líneas). | `servers:diagnostics:read`; destino IP/hostname validado, puerto 1-65535 solo en TCP, sin escaneo masivo. |
| `servers.windows_event_export` | Exportación acotada de eventos de `Application`, `System` o `Security` (máximo 100, 50 por defecto) en `jsonl` o `csv`, con filtros de nivel y fecha; contenido máximo 128 KiB. | `servers:diagnostics:read`; `supported=false` en no Windows. |
| `servers.catalog_scripts` | Lista scripts PowerShell aprobados, versionados y firmados por SHA-256, con sus parámetros y límites. | `servers:diagnostics:read`; catálogo inmutable, sin exponer código ejecutable. |
| `servers.run_catalog_script` | Ejecuta un script del catálogo aprobado (`windows.service.dependencies`, `windows.network.proxy`, `windows.performance.snapshot`) con parámetros Zod, timeout y salida máxima acotada. | `servers:diagnostics:read`; solo Windows/WinRM; no acepta comandos ni código del usuario. |

Las consultas de diagnóstico tienen tiempo máximo (15 s en SSH y 45 s en WinRM) y salida acotada (64 KiB en SSH y 256 KiB en WinRM). Las instalaciones de Windows Update permiten hasta 900 s. Las operaciones quedan auditadas como `server.diagnostic.operation`, `server.diagnostic.denied` o `server.diagnostic.failed` sin guardar la salida ni credenciales.

### Archivos, permisos y recursos compartidos

| Herramienta | Qué hace | Permiso y límites |
| --- | --- | --- |
| `servers.list_directory` | Lista archivos y carpetas de una ruta permitida. | `servers:files:read`; máximo 200 entradas, 100 por defecto. |
| `servers.read_text` | Lee un archivo de texto UTF-8 de hasta 64 KiB (marca `truncated` si hay más). | `servers:files:read`; bloquea nombres sensibles (`.env`, llaves privadas, `.pem`, `.key`, `.p12`, `.pfx`, `.kdbx`, etc.). |
| `servers.search_files` | Busca archivos o carpetas por nombre dentro de una ruta permitida, de forma acotada y sin seguir enlaces simbólicos. | `servers:files:read`; máximo 200 resultados, 50 por defecto. |
| `servers.get_permissions` | Devuelve propietario, grupo, modo y ACL de una ruta. En Windows, propietario, grupo y reglas ACL. | `servers:files:read`. |
| `servers.list_shares` | Lista recursos compartidos: SMB en Windows y secciones de Samba en Linux. | `servers:files:read`. |
| `servers.web_roots` | Lista las raíces permitidas (`fileRoots` efectivas) y el separador del SO para elegir dónde publicar páginas web. | `servers:files:read`; sirve para elegir una carpeta válida antes de publicar. |
| `servers.create_web_page` | Publica una página HTML completa en `directory` y `fileName` (`.html`/`.htm`, default `index.html`) dentro de las rutas permitidas; crea la carpeta si falta y funciona en Windows y Linux. | `servers:write`; máximo 32000 caracteres; no ejecuta comandos; audita `files.web_page` sin guardar el contenido. |
| `servers.iis_publish_targets` | Lista destinos IIS existentes (sitio raíz, aplicación o directorio virtual) cuyo `physicalPath` está dentro de `fileRoots`, con estado del sitio, pool y destinos excluidos con el motivo. | `servers:inventory:read`; Windows/WinRM; `supported=false` sin IIS; a lo sumo 100 sitios, 200 aplicaciones y 200 directorios virtuales. |
| `servers.create_iis_web_page` | Publica una página HTML completa en un sitio, aplicación o directorio virtual IIS existente (`siteName`, `targetPath`, `subfolder`, `fileName`, `overwrite`), verifica que el `physicalPath` esté dentro de `fileRoots`, crea la subcarpeta y devuelve el estado del sitio y el pool. | `servers:write`; máximo 32000 caracteres; no ejecuta comandos; audita `files.web_page_iis` e `iis.publish_target` sin guardar el contenido. |
| `servers.create_folder` | Crea una solicitud pendiente para crear una carpeta. | `servers:files:write`; aprobación posterior obligatoria. |
| `servers.write_text_file` | Solicita escribir un archivo de texto UTF-8 (máximo 32000 caracteres; `overwrite` opcional) dentro de una raíz permitida. | `servers:files:write`; aprobación posterior obligatoria. |
| `servers.copy_path` | Solicita copiar un archivo o carpeta dentro de la misma raíz permitida (`destination`, `overwrite` opcional). | `servers:files:write`; aprobación posterior obligatoria. |
| `servers.move_path` | Solicita mover un archivo o carpeta dentro de la misma raíz permitida (`destination`, `overwrite` opcional). | `servers:files:write`; aprobación posterior obligatoria. |
| `servers.delete_path` | Solicita eliminar un archivo o carpeta dentro de una raíz permitida (`recursive` para carpetas no vacías). | `servers:files:write`; aprobación posterior obligatoria. |
| `servers.create_shared_folder` | Crea una solicitud de carpeta compartida. Linux: `mode`, `owner`, `group`; Windows: `shareName`, `principal`, `access` (`read`, `modify`, `full`) creando recurso SMB y ACL NTFS. | `servers:shares:manage`; aprobación posterior obligatoria. |
| `servers.set_permissions` | Crea una solicitud de cambio de permisos. Linux: `mode` octal, `owner`, `group`, `recursive`. Windows: `owner`, `acl` (`principal`, `rights`, `access`), `recursive`. | `servers:shares:manage`; aprobación posterior obligatoria. |

Todas las rutas se resuelven contra `fileRoots` del servidor. Por defecto Linux permite `/var/www`, `/srv`, `/opt` y `/etc/nginx`; Windows permite `C:\inetpub` y `C:\Shares`. Para páginas web, `servers.create_web_page` y las variantes `servers.deploy`/`servers.write_file` reciben `directory` (ruta absoluta dentro de una raíz permitida; se crea si no existe) y `fileName` (`.html`/`.htm`); `servers.web_roots` lista las carpetas disponibles. En Windows con IIS instalado, `servers.iis_publish_targets` lista los sitios, aplicaciones y directorios virtuales cuyo `physicalPath` cae dentro de `fileRoots`, y `servers.create_iis_web_page` publica en ellos (sitio como `targetPath: "/"`, aplicación o directorio virtual por su ruta, con `subfolder` opcional), creando la carpeta y devolviendo estado del sitio y pool; los destinos fuera de `fileRoots` se excluyen con su motivo. En el detalle del servidor, el panel **Publicar página web** permite elegir un destino IIS (cuando existe y está permitido), la carpeta permitida o una subcarpeta y publicar el HTML sin depender de una ruta fija.

**Ciclo de vida de una página web:** (1) descubrir raíces permitidas con `servers.web_roots` y destinos IIS con `servers.iis_publish_targets`; (2) elegir raíz/destino, subcarpeta y nombre `.html`/`.htm`; (3) el backend valida HTML completo (máximo 32000 caracteres), nombre, subcarpeta y que la ruta quede dentro de `fileRoots`; (4) el module de publicación crea la carpeta si falta y escribe el archivo UTF-8 por SSH/WinRM con `overwrite` configurable, sin shell ni comandos; (5) la respuesta devuelve ruta, bytes y estado IIS, pero no inicia el sitio ni recarga servicios; (6) las actualizaciones reutilizan el mismo flujo y no hay rollback automático: para retirar/restaurar se sobrescribe o se usan las operaciones de archivos aprobadas; (7) todo queda auditado (`files.web_page`, `files.web_page_iis`, `iis.publish_target`) sin guardar contenido ni secretos. En el panel, la vista previa de destino usa la misma función compartida que el backend.

Un admin puede definir raíces concretas desde **Configuración → Carpetas permitidas** o al crear/actualizar un servidor con el campo `fileRoots` en `createServer`/`updateServer`; la vista de configuración guarda sin reenviar credenciales y audita `server.file_roots.updated`. Se rechazan rutas relativas, `..`, enlaces simbólicos y rutas fuera de la allowlist. Las lecturas y cambios de archivos se auditan como `server.files.operation`, `server.files.denied`, `server.files.failed` y `file.change.*` sin guardar contenido.

### Logs y auditoría

| Herramienta | Qué hace | Permiso |
| --- | --- | --- |
| `servers.search_logs` | Búsqueda literal en logs permitidos. | `servers:diagnostics:read`. |
| `servers.log_sources` | Fuentes de log disponibles y permitidas. | `servers:diagnostics:read`. |
| `audit.search` | Consulta eventos de auditoría con filtros `eventType`, `actor`, `targetType`, `targetId`, `from`, `to` y `limit` (máximo 200). | `audit:read`. |

`audit.search` devuelve los eventos con `detailsJson`; la propia consulta queda registrada como `audit.searched`. Ejemplos de eventos: `role.permission.updated`, `user.permission.updated`, `server.file_roots.updated`, `file.change.requested`, `file.change.approved`, `file.change.rejected`, `file.change.succeeded`, `file.change.failed`, `action.approved`, `action.rejected`, `server.diagnostic.operation` y `server.inventory.operation`.

Los eventos encadenados incluyen `chainIndex`, `previousHash` y `hash` SHA-256; cada alta usa un bloqueo de transacción para evitar bifurcaciones de la cadena. Para evidencia/exportación, la API REST (sesión y permiso `audit:read`) ofrece `GET /api/audit/export?format=jsonl|csv` con los mismos filtros (`eventType`, `actor`, `targetType`, `targetId`, `from`, `to`) y límite configurable hasta 5000; cada exportación registra `audit.exported`. `GET /api/audit/verify` revisa la cadena y registra `audit.chain.verified`; los eventos anteriores a la migración de cadena no tienen hash y se consideran legado.

### Inventario de seguridad y cumplimiento

| Herramienta | Qué hace | Permiso y notas |
| --- | --- | --- |
| `servers.list_certificates` | Lista certificados TLS y su vencimiento (`validTo`, `daysRemaining`). Linux: archivos `.crt`/`.pem` en rutas comunes (`/etc/ssl`, `/etc/letsencrypt`, `/etc/pki/tls`, `/etc/nginx`). Windows: almacenes `LocalMachine\My` y `LocalMachine\Root`. | `servers:inventory:read`. |
| `servers.list_packages` | Lista paquetes instalados (`dpkg-query`/`rpm` en Linux; programas del registro en Windows), con `filter` y `limit` (máximo 200). | `servers:inventory:read`. |
| `servers.pending_updates` | Actualizaciones pendientes (`apt`, `dnf`, `yum` o `zypper` en Linux, con versión actual/disponible y repositorio; Windows Update en Windows). | `servers:inventory:read`. |
| `servers.linux_ssh_config` | Configuración efectiva allowlist de OpenSSH en Linux y huellas de llaves de host. | `servers:inventory:read`; `supported=false` en Windows. |
| `servers.linux_web_inventory` | Estado, versión y prueba de configuración de nginx/Apache/HAProxy/Caddy y sitios nginx/Apache disponibles/habilitados. | `servers:inventory:read`; `supported=false` en Windows. |
| `servers.linux_system_inventory` | Inventario/diagnóstico Linux ampliado: distro/kernel/virtualización, CPU/memoria/swap, systemd (fallidas, timers, sockets), discos/LVM/RAID/SMART/inodos, red/firewall, SELinux/AppArmor, UID 0, sudoers/grupos, sesiones, kernels y contenedores. | `servers:inventory:read`; `supported=false` en Windows. |
| `servers.linux_security_inventory` | Inventario de seguridad Linux: SELinux (disponible, modo, política, booleanos allowlist) y AppArmor (disponible, habilitado, perfiles enforce/complain). | `servers:inventory:read`; `supported=false` en Windows. |
| `servers.web_deploy_plan` | Genera una receta paso a paso para desplegar un sitio estático en Linux/SSH: recomienda motor (`auto`/`nginx`/`apache2`/`caddy`/`haproxy`), indica si falta instalar el paquete, publicar el HTML, habilitar o crear el sitio (con plantilla de configuración si es manual), recargar validando, abrir el firewall y verificar el puerto. | `servers:inventory:read`; params `webServer`, `port` (default 80), `serverName` (default `_`), `siteName`, `documentRoot`; las operaciones de cambio se ejecutan después con `operations.request` y aprobación. |
| `servers.list_firewall_rules` | Reglas de firewall activas (`ufw`, `firewall-cmd`, `nft` o `iptables` en Linux; Windows Firewall en Windows). | `servers:inventory:read`; `limit` máximo 200. |
| `servers.windows_details` | Edición, versión, build, arquitectura, hardware, BIOS/UEFI, licenciamiento y discos físicos de Windows. | `servers:inventory:read`; `supported=false` en servidores no Windows. |
| `servers.windows_features` | Roles y características de Windows con estado y origen de consulta. | `servers:inventory:read`; `supported=false` en servidores no Windows. |
| `servers.windows_volumes` | Volúmenes lógicos de Windows con tamaño, espacio libre, uso, salud y estado BitLocker. | `servers:inventory:read`; `supported=false` en servidores no Windows. |
| `servers.windows_hotfixes` | Hotfixes instalados en Windows con KB, descripción, fecha e instalador (máximo 100, más recientes primero). | `servers:inventory:read`; `supported=false` en servidores no Windows. |
| `servers.windows_firewall_policy` | Perfiles de Windows Firewall (acciones por defecto y logging) y hasta 500 reglas con estado/dirección/acción/perfil. | `servers:inventory:read`; `truncated=true` si hay más de 500 reglas; `supported=false` en no Windows. |
| `servers.windows_vss` | Copias de sombra recientes y almacenamiento VSS (usado, asignado, máximo). | `servers:inventory:read`; `supported=false` en no Windows; `vssAvailable=false` si VSS no responde. |
| `servers.windows_sessions` | Sesiones locales activas (interactiva, RDP o en caché) con usuario, dominio, tipo, logon ID y hora de inicio (máximo 100). | `servers:inventory:read`; `supported=false` en no Windows. |
| `servers.windows_network_profiles` | Perfiles de conexión de red con interfaz, categoría Private/Public/Domain y conectividad IPv4/IPv6 (máximo 50). | `servers:inventory:read`; `supported=false` en no Windows. |
| `servers.windows_local_users` | Usuarios locales (SID, estado, descripción, último inicio, expiración de contraseña; máximo 200) y grupos locales con SID, descripción y hasta 25 miembros (máximo 50). | `servers:inventory:read`; `supported=false` en no Windows. |
| `servers.windows_update_compliance` | Actualizaciones pendientes (KB, título, categorías, severidad, reinicio, tamaño; máximo 100), historial reciente (máximo 20), `rebootRequired`, `truncated` y `lastSearchAt`. | `servers:inventory:read`; `supported=false` en no Windows. |
| `servers.windows_disks` | Discos físicos con salud, medio/bus, firmware y contadores SMART/reliability (máximo 50). | `servers:inventory:read`; `smartAvailable=false` si no hay contadores; `supported=false` en no Windows. |
| `servers.windows_disk_quotas` | Cuotas NTFS por volumen/usuario (máximo 200). | `servers:inventory:read`; `quotasAvailable=false` si no están disponibles; `supported=false` en no Windows. |
| `servers.windows_certificates` | Certificados de `LocalMachine\My`, `Root` y `CA` con huella, vigencia, días restantes, clave privada y nombre (máximo 200). | `servers:inventory:read`; `supported=false` en no Windows. |
| `servers.iis_inventory` | Sitios IIS con ruta física, bindings y directorio de logs, aplicaciones y pools de aplicaciones. | `servers:inventory:read`; `supported=false` si el servidor no tiene IIS/Windows. |
| `servers.list_scheduled_tasks` | Tareas programadas (cron y systemd timers en Linux; Task Scheduler en Windows). | `servers:inventory:read`; `limit` máximo 200. |
| `servers.reboot_required` | Indica si el servidor requiere reinicio y los motivos detectados. | `servers:inventory:read`. |
| `servers.time_sync` | Estado de sincronización horaria (NTP) y zona horaria. | `servers:inventory:read`. |
| `servers.reboot_verification` | Compara `lastBootAt` del servidor Windows o `bootTime` del inventario Linux con la fecha ISO `since` para confirmar si reinició tras un cambio. | `servers:inventory:read`; `supported=false` si el conector no expone detalles del sistema; devuelve `rebooted: null` sin `since`. |
| `servers.list_connections` | Conexiones TCP activas con dirección, puerto, estado y proceso cuando está disponible. | `servers:inventory:read`; `limit` máximo 200. |

Las consultas de inventario auditán `server.inventory.operation`, `server.inventory.denied` y `server.inventory.failed` con operación, resultado y duración, sin guardar la salida ni secretos.

### Nube, resumen y administración existente

| Herramienta | Qué hace | Permiso |
| --- | --- | --- |
| `cloud.instances` | Lista instancias AWS/Azure importadas dentro del alcance. | `cloud:read`. |
| `cloud.refresh` | Actualiza el estado de una instancia autorizada. | `cloud:read` + alcance. |
| `cloud.request_action` | Solicita encender, apagar o reiniciar una instancia; requiere aprobación en el panel. | `cloud:request`. |
| `cloud.actions` | Consulta solicitudes cloud visibles. | `cloud:read`. |
| `infra.overview` | Resumen consolidado: inventario de servidores, solicitudes visibles, conteos y nube (instancias y solicitudes) si hay `cloud:read`. | Sin permiso propio; cada sección respeta permisos y alcance. |
| `servers.list_files`, `servers.download_file` | Listan y descargan archivos de `/var/www/infraops-demo` (máximo 100 archivos, 1 MiB). | `servers:read` + alcance; SSH. |
| `servers.write_file`, `servers.deploy` | Escriben o publican solo `/var/www/infraops-demo/index.html` (UTF-8, máximo 1 MiB). | `servers:write` + alcance; SSH. |
| `servers.run_command` | Ejecuta operaciones enumeradas (`hostname`, `uptime`, `disk_usage`, `memory_usage`, `nginx_*`), sin shell libre. | Root/Admin + `servers:exec`; SSH. |

## Casos de uso

### «¿Qué corre en el puerto 3000 y dónde está?»

1. `servers.list` para obtener el `id` del servidor.
2. `servers.find_port` con `{ serverId, port: 3000 }`.
3. La respuesta incluye `address`, `process`, `pid`, `user`, `command` y `workingDirectory`. Si el proceso no es visible por permisos del usuario remoto, esos campos pueden venir vacíos.
4. Para contexto adicional usa `servers.system_info`, `servers.listening_ports`, `servers.list_processes` o `servers.tail_log`.

Requiere `servers:diagnostics:read` y alcance sobre el servidor.

### «¿Por qué está fallando un servicio?»

1. `services.list` para localizar el servicio y su estado.
2. `servers.tail_log` con `unit: "<nombre>.service"`, `lines: 100`, `level: "error"` y opcionalmente `since` en ISO 8601.
3. Si necesitas buscar un texto concreto, `servers.search_logs` con `pattern` y el mismo origen.
4. En Linux también puedes consultar `servers.log_sources` para ver servicios activos y archivos de log permitidos.

### «¿Quién tiene acceso a esta carpeta?»

1. `servers.get_permissions` con `{ serverId, path }`.
2. En Linux devuelve propietario, grupo, modo y líneas de ACL; en Windows, propietario y reglas ACL.
3. Para recursos compartidos usa `servers.list_shares` y, si hace falta, `servers.list_directory` o `servers.search_files` para localizar la ruta.

### «Crear una carpeta compartida con permisos»

1. El solicitante usa `servers.create_shared_folder` con la ruta y los parámetros del sistema operativo:
   - Linux: `path`, `mode`, `owner`, `group`.
   - Windows: `path`, `shareName`, `principal`, `access`.
2. La herramienta devuelve una solicitud `pending`; no ejecuta nada todavía.
3. Otra persona con `servers:shares:manage` entra en **Aprobaciones → Archivos y permisos** y pulsa **Aprobar** o **Rechazar**. Nadie puede aprobar su propia solicitud.
4. Al aprobar se ejecuta en el servidor y la solicitud queda `succeeded` o `failed`; todo queda auditado (`file.change.*`).

### «¿Qué certificados están por vencer?»

1. `servers.list_certificates` sobre el servidor autorizado.
2. Revisa `subject`, `issuer`, `validTo` y `daysRemaining`; en Linux `source` indica el archivo y en Windows el almacén.

### «¿Qué servidores tienen parches o reinicio pendiente?»

1. `servers.list` para recorrer el inventario permitido.
2. Por cada servidor: `servers.pending_updates`, `servers.reboot_required` y, si necesitas detalle, `servers.list_packages` con filtro.
3. Complementa con `servers.time_sync` para detectar problemas de hora.

### «¿Qué cambió y quién lo aprobó?»

1. `audit.search` con filtros como `eventType: "file.change.approved"`, `eventType: "action.approved"` o `actor`.
2. Usa `from` y `to` en ISO 8601 para acotar el periodo.
3. Combina con `actions.list`, `infra.overview` o `servers.tail_log` / `servers.search_logs` según el incidente.

### «¿Cómo está mi inventario y qué hay pendiente?»

1. `infra.overview` devuelve conteos y listas respetando permisos y alcance.
2. Completa con `servers.health`, `services.list` y las consultas de inventario de seguridad permitidas.

### «¿Hay conexiones o reglas de firewall inesperadas?»

1. `servers.list_connections`, `servers.listening_ports` y `servers.list_firewall_rules`.
2. Revisa también `servers.list_system_users` y `servers.list_shares` para auditar accesos.

## Seguridad, allowlists y aprobaciones

- **Allowlist de archivos (`fileRoots`)**: por defecto Linux `/var/www`, `/srv`, `/opt`, `/etc/nginx`; Windows `C:\inetpub`, `C:\Shares`. Se puede configurar por servidor con `fileRoots` en `createServer`/`updateServer`. Las rutas fuera de la allowlist, con `..` o con enlaces simbólicos se rechazan.
- **Archivos sensibles**: `read_text` bloquea por nombre `.env`, `id_rsa`, `id_ed25519`, `.pem`, `.key`, `.p12`, `.pfx`, `.kdbx`, `.jks` y similares. Otros archivos fuera de la allowlist no son accesibles.
- **Logs**: solo se leen archivos de la allowlist inicial (`/var/log/syslog`, `/var/log/messages`, `/var/log/auth.log`, `/var/log/secure`, logs de nginx/apache), unidades systemd o registros de eventos `Application`, `System` y `Security`. No se aceptan rutas arbitrarias.
- **Límites**: todas las listas están acotadas, las conexiones tienen timeout y la salida máxima es 64 KiB en SSH y 256 KiB en WinRM. El texto de `read_text` se limita a 64 KiB y las líneas de log a 1000 caracteres.
- **Aprobaciones**: `create_folder`, `create_shared_folder` y `set_permissions` crean una solicitud en `file_change_requests`. Requieren una segunda persona con el permiso adecuado y alcance sobre el servidor; el solicitante no puede aprobarla. La UI de **Aprobaciones** muestra la sección **Archivos y permisos**.
- **Auditoría**: las operaciones y denegaciones se registran sin contraseñas, tokens, contenido de archivos ni salida de logs. Los tokens MCP aplican siempre el permiso efectivo de su dueño (usuario → rol → defecto).
- **Sin shell libre**: las herramientas usan comandos fijos o argumentos validados; no existe ejecución de shell arbitraria.

## Diferencias Linux y Windows

| Capacidad | Linux (SSH) | Windows (WinRM/PowerShell) |
| --- | --- | --- |
| Archivos | SFTP/SSH, sin seguir enlaces simbólicos | PowerShell y .NET con `GetFullPath` y comprobación de reparse points |
| Permisos | `stat` y `getfacl`; cambios con `chmod`/`chown` | `Get-Acl`; cambios con `owner` y `icacls` (`acl`) |
| Compartidos | Secciones de Samba (`testparm -s`) | `Get-SmbShare`, `Get-SmbShareAccess`; creación con `New-SmbShare` + `icacls` |
| Logs | `journalctl` y archivos permitidos | `Get-WinEvent` en `Application`, `System`, `Security` |
| Certificados | Archivos `.crt`/`.pem` en rutas comunes | Almacenes `LocalMachine\My` y `LocalMachine\Root` |
| Paquetes y parches | `dpkg-query`/`rpm`; operaciones con `apt-get`, `dnf`, `yum` o `zypper` | Registro de programas y Windows Update |
| Firewall | `ufw`, `firewall-cmd`, `nft`, `iptables` (lectura y operaciones de puertos) | `Get-NetFirewallRule` |
| Tareas programadas | `crontab` y `systemctl list-timers` | `Get-ScheduledTask` |
| Conexiones | `ss -tnpH` | `Get-NetTCPConnection` |
| Hora | `timedatectl` | `w32tm` y `Get-TimeZone` |

Algunas operaciones requieren privilegios en el host remoto: por ejemplo, crear un recurso SMB o leer el registro de eventos `Security` en Windows suele requerir permisos de administrador; en Linux, leer ciertos logs o ejecutar operaciones administrativas puede depender de los permisos del usuario SSH o de `sudo` configurado.

## Errores frecuentes

| Situación | Causa probable | Qué hacer |
| --- | --- | --- |
| `No tienes permiso para esta operación` | Falta el permiso efectivo para la herramienta. | Revisa **Roles y permisos** y **Permisos por usuario** en Configuración. |
| `No tienes acceso a este servidor` | El servidor está fuera del alcance del usuario/token. | Ajusta el alcance en **Usuarios y roles**. |
| `La ruta no está dentro de las raíces permitidas` | La ruta no pertenece a `fileRoots` o contiene `..`. | Usa una ruta dentro de las raíces configuradas; pide a un admin que amplíe `fileRoots` si hace falta. |
| `El archivo está protegido por su nombre sensible` | Intento de leer `.env`, llaves o credenciales. | No leas secretos por MCP; usa el gestor de secretos correspondiente. |
| `La solicitud ya fue revisada` / aprobación propia rechazada | La solicitud ya no está pendiente o la persona solicitante intenta aprobarla. | Pide la revisión a otra persona autorizada. |
| `El conector no admite operaciones de ...` | El servidor usa un conector sin esa capacidad o la configuración está incompleta. | Verifica el conector (`ssh`/`winrm`) y la versión desplegada. |
| `No se pudo completar la operación de diagnóstico/archivos/inventario` | Fallo de red, timeout, permisos remotos o error del conector. | Revisa conectividad, credenciales y privilegios en el host; consulta la auditoría del servidor. |
| `El archivo no es texto UTF-8 válido` | El archivo es binario o no es UTF-8. | Usa una herramienta específica o revisa el archivo en el host. |
| `La respuesta ... superó el tamaño permitido` | La salida remota excede el límite. | Reduce el límite, filtra o consulta un rango menor. |

## Verificación rápida

Con el backend compilado y la migración aplicada (`pnpm db:deploy`), el flujo mínimo para validar una instalación es:

1. Crear un token en **Acceso MCP**.
2. Ejecutar `servers.list` y `services.list` con un servidor dentro del alcance.
3. Ejecutar `servers.find_port` con el puerto de un servicio conocido.
4. Ejecutar `servers.log_sources` y `servers.search_logs` con un patrón conocido.
5. Ejecutar `servers.list_directory` sobre una ruta permitida.
6. Solicitar `servers.create_folder` y aprobarlo con otra cuenta en **Aprobaciones**.
7. Consultar `audit.search` filtrando por `file.change.approved` o `file.change.succeeded`.

Para pruebas de autorización y alcance, consulta `backend/test/mcp-diagnostics.test.mjs`, `backend/test/mcp-files-inventory.test.mjs`, `backend/test/operations.test.mjs` y `backend/test/diagnostics.test.mjs`.
