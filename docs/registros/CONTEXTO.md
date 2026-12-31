# Contexto del proyecto

## Avance — 2026-12-31 — Fase 3 / Subplan 03: Opción A implementada (bootstrap seguro y sudoers solo helpers)

### Objetivo

Implementar la Opción A del informe de automatización segura: bootstrap atómico con detección de conflictos, backup/rollback, validación completa de `sudoers`, bloqueo, hashes y deriva, y eliminar del `sudoers` los comandos directos migrando las operaciones Linux a helpers con acciones allowlist.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `scripts/templates/infraops-bootstrap-helper.sh` (nuevo): plantilla del bootstrap endurecido (`state`, `apply`, `rollback`).
- `scripts/generate-bootstrap-helper.mjs`: genera el helper con cabecera `# INFRAOPS MANAGED`, hashes por helper, hash del bundle y modo `--check`.
- `installer/helpers/infraops-bootstrap-helper` (regenerado, 23 helpers embebidos, bundle `23e00983553e40ca3cb295b3b3e908fa8f106ba1bbd3ef72181a7b3ca8ff8ca5`).
- Helpers nuevos: `infraops-service-helper`, `infraops-sysctl-helper`, `infraops-package-helper`, `infraops-ssh-helper`, `infraops-firewall-helper`, `infraops-web-config-helper`.
- `installer/helpers/infraops-access-helper`: ampliado con `user-status/create/delete/lock/shell` y `group-create/delete/member`.
- `backend/src/interfaces/server-connector.ts`, `backend/src/connectors/ssh-connector.ts`, `backend/src/connectors/linux-hardening.ts`, `backend/src/operations/linux/bootstrap.ts`.
- Tests: `backend/test/operations.test.mjs`, `backend/test/helpers-versioned.test.mjs`, `backend/test/diagnostics.test.mjs`, `backend/test/protocols.test.mjs`.
- `docs/guias/GUIA_BOOTSTRAP_SEGURO_SUDOERS.md` (nueva), `docs/reglas/REGLAS_DESARROLLO.md`, `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/guias/INFORME_AUTOMATIZACION_SEGURA_SUDOERS.md`.

### Resultado y validación

- Bootstrap: valida usuario/perfil, `flock` global, detección de conflictos con archivos ajenos, backup atómico `0700`, instalación versionada por hash en `/usr/local/lib/infraops/helpers/<hash>/`, symlinks atómicos, `sudoers` sin extensión en `/etc/sudoers.d/90-infraops-<host>-<usuario>` solo con reglas de helpers, `visudo -cf`, `visudo -c` completo, `sudo -l -U`, migración de `sudoers` legado gestionado, `restorecon`, estado/marcadores con hashes y rollback automático/explícito.
- Backend: `linux.bootstrap.profile.apply` ahora `supportsRollback: true`, rechaza conflictos en preflight, expone deriva/hash/backup y llama rollback con el backup previo; migradas todas las invocaciones `sudo -n` de operaciones Linux a los helpers anteriores (sin `systemctl`, `sysctl`, gestores de paquetes, cuentas, SSH, firewall ni pruebas web directas en `sudoers`).
- `node scripts/generate-bootstrap-helper.mjs --check`: correcto (23 helpers, hash `23e00983...`).
- `bash -n` sobre todos los helpers: correcto.
- `pnpm lint`: correcto. `pnpm test` completo: 197 aprobadas, 0 fallidas, 5 omitidas (incluye corrección de fixtures SSH de diagnóstico/protocolos para el prefijo `export PATH=...` ya existente y prueba nueva de estado/rollback del bootstrap).
- Validado en vivo en Rocky (`d785359` desplegado en `.130`, helper nuevo instalado en Rocky): `linux.bootstrap.profile.apply helpers` (`9ee6c484`, 2/2 aprobaciones) → **succeeded**, `pending→applied`, `verified=true`, `bootstrapBundleHash=23e00983553e40ca3cb295b3b3e908fa8f106ba1bbd3ef72181a7b3ca8ff8ca5`, `bootstrapSudoersFile=/etc/sudoers.d/90-infraops-localhost-camilo`, `bootstrapBackupId=bootstrap-camilo-20261231T171247Z-3086`; preview posterior rechaza “ya aplicado” (idempotencia por hash); 0 operaciones activas. Inventarios con sudoers reducido validados: hardening (SSH vía `infraops-ssh-helper`), storage, backup y security responden con sus helpers; preview de firewall (`linux.firewall.port.allow` 8443/tcp) lee estado vía `infraops-firewall-helper` (`backend`/`port-read`). Permanece el ancla mínima `/etc/sudoers.d/infraops-helpers` solo para `infraops-bootstrap-helper *`. Pendiente: validar en vivo escrituras de service/package/sysctl/access/web-config, rollback explícito, rechazo de conflictos y luego Debian/Ubuntu.

## Avance — 2026-12-31 — Fase 3 / Subplan 03: informe de automatización segura de sudoers/helpers

### Objetivo

Documentar riesgos del bootstrap automático de `sudoers`/helpers en servidores existentes y proponer un diseño seguro con alternativas y fases de implementación.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `docs/guias/INFORME_AUTOMATIZACION_SEGURA_SUDOERS.md` (nuevo): análisis detallado de riesgos (sobrescritura de helpers/sudoers, validación parcial `visudo`, ampliación de privilegios por comodines directos, falta de rollback/drift/lock, SELinux), opciones A/B/C/D, diseño seguro de instalación atómica, reglas sudoers, preflight con diff, pruebas y fases recomendadas.
- `docs/registros/CONTEXTO.md`.

### Resultado y validación

- Informe generado y revisado contra el comportamiento actual de `installer/helpers/infraops-bootstrap-helper`, `scripts/generate-bootstrap-helper.mjs` y la operación `linux.bootstrap.profile.apply`.
- Recomendación: no aplicar el bootstrap automático en servidores con configuración propia hasta implementar la fase 1 segura (conflictos, backup, rollback, `visudo -c` completo, lock, hashes y diff en preflight) y migrar después comandos directos a helpers/agente sin `sudoers`.
- Pendiente: implementar fase 1 y validar en laboratorio.

## Avance — 2026-12-31 — Fase 3 / Subplan 03: perfiles de bootstrap configurables con aprobación

### Objetivo

Convertir los comandos manuales de configuración de servidores en perfiles versionados aplicados mediante una operación controlada con aprobación (`linux.bootstrap.profile.apply`), en lugar de ejecutar comandos sueltos en cada host.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `scripts/generate-bootstrap-helper.mjs` (nuevo): genera `installer/helpers/infraops-bootstrap-helper` embebiendo todos los helpers versionados y un hash SHA-256 del bundle.
- `installer/helpers/infraops-bootstrap-helper` (generado): acciones `state` y `apply <helpers|base> <usuario>`; instala/actualiza helpers en `/usr/local/sbin`, genera `/etc/sudoers.d/infraops-managed-<usuario>` validado con `visudo`, instala paquetes base (`apt`/`dnf`/`yum`/`zypper`) en perfil `base` y registra hash del bundle aplicado en `/var/lib/infraops/bootstrap-<perfil>-<usuario>.version`.
- `backend/src/interfaces/server-connector.ts`, `backend/src/connectors/ssh-connector.ts`: métodos `getLinuxBootstrapState`/`applyLinuxBootstrapProfile`.
- `backend/src/operations/linux/bootstrap.ts` (nuevo): `linux.bootstrap.profile.apply` (crítica, 2 aprobaciones, sin rollback, timeout 600 s; catálogo 101 → 102 operaciones).
- `backend/src/operations/catalog.ts`, `backend/test/operations.test.mjs`, `operations-lifecycle.test.mjs`.
- `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `bash -n installer/helpers/infraops-bootstrap-helper`: correcto.
- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 42 aprobadas, 0 fallidas.
- `eda9c52` desplegado en `.130`; `infraops-bootstrap-helper` instalado una sola vez en Rocky con regla sudoers.
- Validado en vivo en Rocky: `linux.bootstrap.profile.apply` `helpers` (`c3dce392...`, 2/2) → **succeeded**, `pending→applied`, `bootstrapBundleHash=2887964337f8459c136ecf79430ce4da671cfc011c46113e83e5d8faed59d823`, `bootstrapUser=camilo`; preview posterior rechaza “El perfil de bootstrap ya está aplicado con la versión actual del bundle” (idempotencia por hash); 0 operaciones activas.
- Siguiente: convertir en perfiles/aprobaciones el alta del agente saliente, autorización en gateway, alias de host y configuración restante de servidores (manteniendo una instalación inicial mínima del helper de bootstrap).

## Avance — 2026-12-31 — Fase 3 / Subplan 03: agente de salida sin SSH entrante

### Objetivo

Cumplir el criterio de conector/agente sin SSH entrante mediante un túnel inverso SSH saliente restringido desde el servidor gestionado hacia InfraOps, reutilizando el conector SSH existente.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `installer/agent/infraops-agent` (nuevo): proceso `ssh -N -T` con `ExitOnForwardFailure`, keepalive y túnel `127.0.0.1:<puerto>:127.0.0.1:22`.
- `installer/agent/infraops-agent.service` (nuevo): unidad systemd con usuario `infraops-agent`, reinicio automático y `EnvironmentFile=/etc/infraops-agent.conf`.
- `installer/agent/install-agent.sh` (nuevo): crea usuario/clave/configuración, instala script y servicio, inicia el agente y muestra la clave pública.
- `docs/guias/GUIA_AGENTE_SIN_SSH.md` (nuevo): guía de autorización restringida con `authorized_keys` (`restrict,port-forwarding,permitlisten`), registro del servidor en `127.0.0.1:<puerto>` y prueba con SSH entrante bloqueado por `firewalld`.
- `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `bash -n installer/agent/infraops-agent installer/agent/install-agent.sh`: correcto.
- Pendiente: instalar agente en Rocky, autorizar clave en `.130`, registrar servidor `127.0.0.1:22022`, validar inventarios/operaciones y probar con `firewalld` bloqueando SSH entrante desde `.130`.

## Avance — 2026-12-31 — Fase 3 / Subplan 03: AppArmor en subperfiles para Debian 13

### Objetivo

Resolver el fallo de `linux.apparmor.profile.set_mode` sobre subperfiles en Debian 13: `aa-complain`/`aa-enforce` 4.1.0 buscan programas en `PATH` y no resuelven `man_filter` aunque devuelvan rc=0.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `installer/helpers/infraops-security-helper`: si `aa-complain`/`aa-enforce` no cambia el modo verificado, localiza el archivo de perfil en `/etc/apparmor.d` que define el perfil/subperfil, añade o quita `complain` en `flags=(...)` de esa cabecera, recarga con `apparmor_parser -r` y restaura el archivo si falla.
- `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `bash -n installer/helpers/infraops-security-helper`: correcto.
- Diagnóstico Debian: `apparmor-utils 4.1.0-1` con `/usr/sbin/aa-complain` devuelve `rc=0` y “Can't find man_filter in the system path list”; en Ubuntu `.130` (apparmor-utils 5.x) `aa-complain man_filter` sí cambia el perfil y la operación `linux.apparmor.profile.set_mode` (`17f4dc82...` complain, `a6ebd02e...` revert) funcionó.
- `48cd049` con fallback por archivo de perfil validado en Debian 13: `linux.apparmor.profile.set_mode` `man_filter enforce→complain` (`3f8abb95...`, 2/2) → **succeeded**, inventario `man_filter=complain` manteniendo `/usr/bin/man` y `man_groff` en `enforce`; reversión `complain→enforce` (`1579bcd4...`, 2/2) → **succeeded**. `apparmor-utils` retirado al finalizar (solicitud `b8613db3...`).

## Avance — 2026-12-31 — Fase 3 / Subplan 03: topología de red NetworkManager, ifcfg e ifupdown

### Objetivo

Añadir operaciones controladas para crear/retirar VLAN, bridge y bond con proveedor NetworkManager (validación en Rocky), además de escritura de configuración `ifcfg` (RHEL/SUSE) e `ifupdown` (Debian) en el helper root.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `installer/helpers/infraops-network-helper`: acciones `topology-state` y `topology-set` con detección de proveedor (`networkmanager`, `ifcfg`, `ifupdown`), creación/eliminación de conexiones NM (VLAN/bridge/bond con IPv4/IPv6 deshabilitados), archivos `ifcfg` y `interfaces.d`, verificación de interfaz con `ip link`.
- `backend/src/interfaces/server-connector.ts`: tipos `LinuxNetworkTopologyState`, `LinuxNetworkTopologyInput` y métodos en `LinuxNetworkConnector`.
- `backend/src/connectors/linux-network.ts`: `parseLinuxNetworkTopologyState`.
- `backend/src/connectors/ssh-connector.ts`: `getLinuxNetworkTopologyState`/`setLinuxNetworkTopology` con validación de nombre (máx. 15), kind y VLAN id.
- `backend/src/operations/linux/network.ts`: nuevas operaciones críticas (2 aprobaciones, rollback) `linux.network.vlan.set`, `linux.network.bridge.set` y `linux.network.bond.set` (catálogo 98 → 101 operaciones).
- `backend/test/linux-network.test.mjs`, `operations.test.mjs`, `operations-lifecycle.test.mjs`.
- `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `bash -n installer/helpers/infraops-network-helper`: correcto.
- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 45 aprobadas, 0 fallidas.
- `3fead08` desplegado en `.130`; `infraops-network-helper` actualizado en Rocky.
- Validado en vivo en Rocky 10.3 con proveedor `networkmanager`: `linux.network.vlan.set` `io-vlan99` (padre `ens160`, id 999, `15b084e7...`) → **succeeded**, interfaz `UP` kind `vlan`; `linux.network.bridge.set` `io-br0` (`e0055f8c...`) → **succeeded**, kind `bridge`; `linux.network.bond.set` `io-bond0` (`e1e7f10d...`) → **succeeded**, kind `bond`. Retiros (`a9ef2747...`/`70145784...`/`2329e2ae...`, 2/2) → **succeeded**; inventario final solo `lo` y `ens160`; 0 operaciones activas. ifcfg/ifupdown implementados en helper pero pendientes de validación en vivo en host con esos proveedores.

## Avance — 2026-12-31 — Fase 3 / Subplan 03: inventario/gestión de repositorios y verificación de firmas

### Objetivo

Cubrir repositorios Linux: inventario normalizado con estado de firma (`gpgcheck`/`signed-by` y presencia de claves), además de habilitar/deshabilitar repositorios ya configurados sin aceptar URLs ni claves arbitrarias.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/connectors/linux-repos.ts` (nuevo): comando de inventario y parser puro para `.repo` (dnf/yum/zypper), `.list` y deb822 `.sources` (apt), incluyendo `enabled`, URI, suites/componentes, `gpgCheck`, referencias de clave, `keyPresent` y `signatureStatus` (`ok|disabled|missing-key`).
- `backend/src/interfaces/server-connector.ts`: tipos `LinuxRepositoriesInventory`, `LinuxRepositoryEntry`, `LinuxRepositoryState`; métodos de inventario y estado/cambio.
- `backend/src/connectors/ssh-connector.ts`: `getLinuxRepositoriesInventory`, `getLinuxRepositoryState`, `setLinuxRepositoryState` mediante `/usr/local/sbin/infraops-repo-helper`.
- `backend/src/connectors/winrm-connector.ts`: stub `supported=false`.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: tool `servers.linux_repositories_inventory`.
- `installer/helpers/infraops-repo-helper` (nuevo): `state|set` para secciones `.repo`, líneas `.list` (marcador `# INFRAOPS-DISABLED`) y bloques `.sources` (`Enabled: yes|no`) con snapshot de permisos/propietario.
- `backend/src/operations/linux/packages.ts`: nueva operación `linux.package.repository.set` (crítica, 2 aprobaciones, rollback restaura estado previo; catálogo 97 → 98 operaciones).
- `backend/test/linux-repos.test.mjs` (nuevo), `capabilities.test.mjs`, `operations.test.mjs`, `operations-lifecycle.test.mjs`.
- `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `bash -n installer/helpers/infraops-repo-helper`: correcto.
- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 43 aprobadas, 0 fallidas (parser apt/dnf, capabilities, operations).
- `2a0b5b1` desplegado en `.130`; `infraops-repo-helper` y sudoers instalados en Rocky.
- Validado en vivo: `servers.linux_repositories_inventory` en Rocky (manager `dnf`, 36 repositorios `.repo`, todos con `signatureStatus=ok` y claves presentes) y en Ubuntu (manager `apt`, 2 repositorios deb822 `.sources` con `signed-by` y `ok`).
- `linux.package.repository.set` `rocky-extras.repo:extras` deshabilitar (`2482b7a4...`, 2/2) → **succeeded**, inventario `enabled=false`; rehabilitar (`b15205fd...`, 2/2) → **succeeded**, inventario `enabled=true`; 0 operaciones activas y archivo `/etc/yum.repos.d/rocky-extras.repo` restaurado a su estado original. Queda pendiente validar en vivo la gestión sobre apt `.sources`/`.list` y zypper.

## Avance — 2026-12-31 — Fase 3 / Subplan 03: restauración real de backups locales Linux

### Objetivo

Cerrar el hueco de restauración de backups: además de verificar en temporal, permitir restaurar un backup local sobre sus rutas originales con validación de seguridad y aprobación crítica.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `installer/helpers/infraops-backup-helper`: acción `restore <nombre>` que valida rutas relativas seguras, comprueba extracción en temporal y extrae con permisos en `/` (`tar -xpzf -C /`).
- `backend/src/interfaces/server-connector.ts`, `backend/src/connectors/ssh-connector.ts`: `restoreLinuxBackup`.
- `backend/src/operations/linux/backup.ts`: nueva operación `linux.backup.restore` (crítica, 2 aprobaciones, sin rollback, `restored=true`; catálogo de 96 a 97 operaciones).
- `backend/test/operations.test.mjs`, `operations-lifecycle.test.mjs`: mock, flujo crítico y catálogo 97.
- `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `bash -n installer/helpers/infraops-backup-helper`: correcto.
- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 41 aprobadas, 0 fallidas.
- `8d99875` desplegado en `.130`; `infraops-backup-helper` actualizado en Rocky.
- Validado en vivo en Rocky 10.3: `linux.backup.create` `rocky_restore_demo` (`a9812bf8...`) → **succeeded**; `linux.backup.restore` (`bb52e970...`, 2/2) → **succeeded**, `restored=true`, `backupState=present`; `linux.backup.remove` (`dbf2d98a...`, 1/1) → **succeeded**, `backups=0` y 0 operaciones activas.

## Avance — 2026-12-31 — Fase 3 / Subplan 03: vhost TLS gestionado con certificados de InfraOps

### Objetivo

Cerrar la integración TLS: crear un vhost habilitado para nginx/Apache (`apache2` o `httpd`) que referencia el certificado y clave gestionados en `/etc/ssl/infraops/<nombre>.crt|.key`, con validación, recarga y rollback del vhost.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/linux/tls.ts`: nueva operación `linux.tls.vhost.set` (1 aprobación, rollback elimina vhost, verifica certificado gestionado y servicio activo; catálogo ampliado de 95 a 96 operaciones).
- `backend/src/interfaces/server-connector.ts`: `LinuxWebSiteCreateInput.tlsCertificateName`.
- `backend/src/connectors/ssh-connector.ts`: `createLinuxWebSite` invoca `infraops-web-site create-tls` con las rutas gestionadas.
- `installer/helpers/infraops-web-site`: acción `create-tls` con plantilla TLS para nginx y Apache (`SSLEngine on`, `SSLCertificateFile`, `SSLCertificateKeyFile`) y validación de rutas de certificado/clave.
- `backend/test/operations.test.mjs`, `operations-lifecycle.test.mjs`: catálogo en 96 operaciones.

### Resultado y validación

- `bash -n installer/helpers/infraops-web-site`: correcto.
- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 42 aprobadas, 0 fallidas.
- `d60eabf` desplegado en `.130`; `infraops-web-site` actualizado en Rocky. `linux.tls.certificate.set` positivo con certificado autofirmado `rocky_demo_cert` (`642a429a...`, 2/2) → **succeeded**.
- Hallazgo Rocky: `linux.web.service.prepare nginx` falló con `configuracion de nginx no disponible` porque Rocky no tiene `sites-available`/`sites-enabled`. Corregido en `infraops-web-engine`: si faltan, crea ambos directorios y `/etc/nginx/conf.d/00-infraops-sites.conf` con `include /etc/nginx/sites-enabled/*;`, manteniendo el layout estándar para `web.site.*`.
- Helper `infraops-web-engine` actualizado en Rocky (`6665567`): `linux.web.service.prepare nginx:80` (`df3e4d5d...`, 2/2) → **succeeded**, `not_ready→ready`.
- `linux.tls.vhost.set` `rocky_tls_demo` nginx:443 con `rocky_demo_cert` (`31bf1f20...`, 1/1) → **succeeded**, `absent→present`, `configTestOk=true`; `servers.linux_tls_inventory` muestra listener 443 en `0.0.0.0` y `[::]`; `servers.listening_ports` confirma 443. TCP 443 no era accesible desde `.130` por `firewalld` (22 sí); se solicitó abrir 443 temporalmente (`45789333...`) para validar HTTPS externo.
- `backend/src/connectors/ssh-connector.ts`: `listCertificates` incluye `/etc/ssl/infraops`; `807b75f` desplegado y validado: `servers.linux_tls_inventory` muestra el certificado gestionado (`CN=rocky.infraops.local`, 29 días restantes, fuente `/etc/ssl/infraops/rocky_demo_cert.crt`) y listeners 443 en `0.0.0.0` y `[::]`.
- Tras aprobar `linux.firewall.port.allow` 443 (`45789333...`, 1/1) → **succeeded**, `servers.network_probe` desde `.130` confirmó `192.168.243.134:443` accesible.
- Limpieza final: usuario detuvo/desinstaló `nginx` y eliminó `/etc/nginx` y `/etc/ssl/infraops/rocky_demo_cert.*`; las solicitudes pendientes de borrado de vhost (`a7229b44...`) y retiro de 443 (`e00f03de...`) se cancelaron al desaparecer los recursos; 0 operaciones activas, puertos solo 22 y 9090, TLS inventory sin listeners ni certificados gestionados.

## Avance — 2026-12-31 — Fase 3 / Subplan 03: soporte web para Apache `httpd` de Rocky/RHEL

### Objetivo

Adaptar las operaciones y helpers web al nombre/packaging de Apache en Rocky/RHEL (`httpd`, `/etc/httpd/conf.d`) sin romper Debian/Ubuntu (`apache2`).

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: `LinuxWebSiteServer` incluye `httpd`.
- `backend/src/connectors/ssh-connector.ts`: rutas `conf.d-available`/`conf.d`, helper `infraops-httpd-site`, inventario de sitios `httpd`.
- `backend/src/operations/linux/web.ts`, `web-site-create.ts`: schemas admiten `httpd` en preparar servicio y crear/eliminar/activar sitios.
- `backend/src/operations/linux/packages.ts`: `httpd` añadido a la allowlist de paquetes.
- `installer/helpers/infraops-httpd-site` (nuevo): `enable|disable` de sitios httpd con enlace desde `conf.d-available` a `conf.d`.
- `installer/helpers/infraops-web-site`: plantilla y rutas para `httpd`.
- `installer/helpers/infraops-web-engine`: `prepare httpd` reescribe `Listen` en `/etc/httpd/conf/httpd.conf`, valida con `httpd -t` y reinicia `httpd`.
- `backend/test/operations.test.mjs`: mock de inventario web con directorios `httpd`.
- `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `bash -n` correcto en helpers web.
- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 34 aprobadas, 0 fallidas.
- `791bcff` desplegado en `.130`; helpers y sudoers actualizados en Rocky (`/usr/local/sbin/infraops-httpd-site *`).
- Validado en vivo en Rocky 10.3: `linux.package.install` `httpd` (`4353bea5...`, versión `2.4.63-20.el10_3.1`) → **succeeded**; `linux.web.service.prepare` `httpd` en 8080 (`29047f7b...`) → **succeeded**, `not_ready→ready`, activo y escuchando en 8080; `linux.web.site.create` `rocky_web_demo` (`96192e8d...`) → **succeeded**, `configTestOk=true`, `/etc/httpd/conf.d-available/rocky_web_demo.conf`; inventario web lo lista `httpd` `available=true`/`enabled=true`; `linux.web.site.set_enabled` disable (`872b0431...`) y enable (`6339600d...`) → **succeeded**; `linux.web.service.reload` `httpd` (`ca726398...`) → **succeeded**, `configTestOk=true`; `linux.web.site.delete` (`4151e258...`) → **succeeded**.
- Limpieza Rocky: 0 operaciones activas; `httpd` desinstalado con `dnf remove` + `/etc/httpd` eliminado; inventario web sin `httpd` instalado ni sitios; solo escucha SSH (22) y Cockpit (9090).

## Avance — 2026-12-30 — Fase 3 / Subplan 03: inicio de validación en vivo Rocky Linux 10.3

### Objetivo

Registrar Rocky Linux 10.3 como tercer servidor del laboratorio multi-distro y validar inventarios/gestor `dnf` antes de instalar helpers.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- Servidor RockY registrado: `infraops-rocky` (`f2a3bf48-ea24-412a-98f2-ab52973766cd`, `192.168.243.134`, SSH puerto 22, usuario `camilo` en `wheel`, fingerprint `SHA256:57evwHWLJMMKpO0JDY5mmdW0JEvWK8aFyA844IZH0FI`).
- `backend/src/connectors/operations-parsers.ts`: `stripRpmArchitecture` parar normalizar nombres `paquete.arquitectura` de `dnf`/`yum`.
- `backend/src/connectors/ssh-connector.ts`: `pendingUpdates` y actualizaciones de seguridad `fnf`/`yum` eliminan sufijo de arquitectura y completan `currentVersion` con `rpm -q`; evita nombres como `kernel.x86_64` y versión actual vacía.
- `backend/test/linux-multidistro.test.mjs`: prueba de normalización de arquitectura RPM.
- `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 4 aprobadas, 0 fallidas.
- Inventarios de solo lectura en Rocky: `Rocky Linux 10.3 (Red Quartz)`, kernel `6.12.0-264.16.1.el10_3.x86_64`, `dnf`/`yum`, `firewalld` activo (`firewall-cmd`/`nft`), SELinux `enforcing`, `NetworkManager` activo, `wheel:camilo`, storage y web inventory correctos.
- Helpers/sudoers instalados en Rocky (`/etc/sudoers.d/infraops-helpers`, `visudo` OK): `servers.linux_security_inventory` devuelve SELinux `available=true`, `mode=enforcing`, `policy=targeted`, 14 booleanos allowlist; `servers.linux_ssh_config` devuelve configuración efectiva (`port=22`, `permitrootlogin=yes`); `servers.list_firewall_rules` devuelve la zona `public` de `firewalld`; inventarios de storage/log/backup/apps/TLS correctos.
- `e72aadd` desplegado y revalidado en `.130`: `servers.pending_updates` devuelve 95 actualizaciones con nombres normalizados (`bluez`, `cockpit`, etc.) y `currentVersion` real vía `rpm` (antes `bluez.x86_64` y vacío).
- Validación positiva Rocky: `linux.firewall.port.allow` TCP 18080 (`1c3e4885...`) → **succeeded**; retiro (`2dec6f53...`) → **succeeded** (`absent→present→absent`); `linux.package.install` `tmux` (`a7002e2c...`, `3.3a-14...`) → **succeeded**; `linux.package.remove` (`e07890d1...`) → **succeeded**; `linux.selinux.mode.set` `enforcing→permissive` (`3b2eaf75...`) y reversión `permissive→enforcing` (`2cb859ee...`) → **succeeded**; `linux.selinux.boolean.set` `httpd_can_network_connect off→on` (`2e6b4035...`) y reversión `on→off` (`54305c1b...`) → **succeeded**.
- Previews Rocky: `linux.package.update_security` pasa preflight con actualizaciones de seguridad pendientes (no aplicado por impacto); `linux.package.clean_cache` rechaza porque la caché ya está vacía; `linux.cron.job.set` y `linux.kernel.module.set` pasan preflight.
- Limpieza Rocky: 0 operaciones activas; SELinux en `enforcing`; booleano en `off`; puerto 18080 retirado; `tmux` desinstalado.
- Implementado y validado DNS con NetworkManager en `installer/helpers/infraops-network-helper` (`9ce0f56`): si `systemd-resolved` no está activo, `dns-state|dns-set|dns-clear` operan sobre las conexiones activas ethernet/wireless con `nmcli` (ipv4/ipv6 DNS e `ignore-auto-dns`), manteniendo el formato canónico `[Resolve]` y snapshot/rollback. En Rocky: `linux.network.dns.set` `192.168.243.2` (`17cae02c...`, 2/2) → **succeeded**, `default→configured`, `resolv.conf` e inventario con `192.168.243.2`; retiro con `servers: []` (`bfbc09fd...`, 2/2) → **succeeded**, `custom→default`, inventario recupera `192.168.243.2` y `search localdomain` por DHCP. La metadata de la operación y la guía se actualizaron para mencionar ambos backends.
- Pendiente multi-distro: validar DNS NetworkManager en AlmaLinux y SUSE; web con Apache `httpd` en Rocky (el schema/helper actual usa `apache2`/`sites-available`); agentes sin SSH entrante.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: validación en vivo de helpers, backup verify y web en Debian

### Objetivo

Validar en Debian 13 los helpers root versionados (acceso, energía y web), la verificación de restauración de backups, la detección de `ifupdown` y el `PATH` remoto con `sbin`.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `installer/helpers/infraops-access-helper`, `infraops-power-helper`, `infraops-nginx-site`, `infraops-web-site`, `infraops-web-engine`, `infraops-backup-helper`, `infraops-security-helper`.
- `backend/src/connectors/ssh-connector.ts`, `linux-network.ts`, `backend/src/operations/linux/backup.ts`, `backend/src/operations/runbooks.ts`.
- `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `linux.backup.create` `debian_verify_demo` (`18554f14...`) → **succeeded**; `linux.backup.verify` (`89998a51...`) → **succeeded**, `restoreVerified=true`; `linux.backup.remove` (`48a25f97...`) → **succeeded**.
- `linux.user.create` `debian_rt_demo` (`f14fea28...`) → **succeeded**; `linux.sudoers.template.set` `service_status` aplicar/retirar (`39dbc6b3...`/`f613562e...`) → **succeeded**; `linux.user.delete` con home (`3fa57aeb...`) → **succeeded**.
- `linux.ssh.authorized_key.add`/`remove` con helper corregido (`8a0df52c...`/`fd14cd70...`, tras `8747915` corregir `grep -Fqx`; fallos previos `26eb37c8...`/`40bfdd44...` con rollback) → **succeeded**, `absent → present → absent`.
- `linux.power.schedule` `restart 3600s` (`7b0a40b9...`) → **succeeded**, `scheduled`; `linux.power.cancel` (`948cd84b...`) → **succeeded**, `idle`.
- `linux.package.install` `nginx` (`23ad4f85...`, `1.26.3-3+deb13u12`) y `apache2` (`91f9eaa0...`, `2.4.72-1~deb13u1`) → **succeeded**; `servers.linux_web_inventory` los detectó correctamente tras `f765071` (PATH remoto con `sbin`).
- `linux.web.service.prepare` Apache en 8080 (`f27ee7a5...`) y nginx en 80 (`4de13096...`) → **succeeded**, ambos activos con `configTestOk=true`.
- `linux.web.site.create` nginx 8081 (`8b810a6f...`) y Apache 8080 (`4446c3aa...`) → **succeeded**, `enabled=true`; `linux.web.site.set_enabled` nginx `enabled→disabled→enabled` (`2d677330...`/`fac0e44c...`) → **succeeded**; `linux.web.service.reload` nginx (`fc393eff...`) → **succeeded**; `linux.web.site.delete` Apache/nginx (`becde20e...`/`2dc59e80...`) → **succeeded**.
- `servers.linux_network_inventory` en Debian: `ifupdown=true`, `networkd=false`, `netplan=false`, `networkManager=false`; runbooks publicados: 9 (4 Windows + 5 Linux); catálogo 95 operaciones.
- Limpieza final: 0 operaciones activas; 0 backups, usuarios/grupos temporales, vhosts ni paquetes `nginx`/`apache2` (purge manual tras pruebas); solo SSH escuchando en 22; helpers y sudoers permanecen instalados.
- Pendientes mayores del Subplan 03 fuera de este bloque: operaciones NetworkManager/`ifcfg`, gestión de repositorios/firmas, conector/agente sin SSH entrante y validaciones positivas en Rocky/AlmaLinux/SUSE, almacenamiento, DNS/netplan, TLS y servicios de aplicación.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: corrección helper de authorized_keys

### Objetivo

Corregir la verificación de presencia de llaves en `infraops-access-helper`: usaba `grep -Fxv` (invertido) y devolvía `absent` aunque la llave estuviera en `authorized_keys`.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `installer/helpers/infraops-access-helper`: `ssh-key state` y comprobación de duplicados en `ssh-key add` ahora usan `grep -Fqx`; `ssh-key remove` mantiene `grep -Fxv` para excluir la línea exacta.
- `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `bash -n`: correcto.
- Prueba manual en Debian: `add` escribió la llave; el fallo de `state` se reprodujo y se corrigió la opción de `grep`. Helper actualizado en Debian y revalidado en vivo con `linux.ssh.authorized_key.add`/`remove` (`8a0df52c...`/`fd14cd70...`).
- `linux.web.service.prepare` `apache2:8080` validado en vivo: **succeeded** (`configTestOk=true`).

## Avance — 2026-12-30 — Fase 3 / Subplan 03: PATH remoto con sbin en SSH

### Objetivo

Corregir la detección de servicios web y herramientas de administración en hosts donde el SSH no interactivo no incluye `/usr/sbin` en `PATH` (detectado en Debian 13: `nginx`/`apache2` instalados aparecían como no instalados).

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/connectors/ssh-connector.ts`: `runSsh` antepone `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` antes de ejecutar cada comando remoto.
- `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 36 aprobadas, 0 fallidas.
- `f765071` desplegado en `.130` y revalidado: `servers.linux_web_inventory` en Debian detecta `nginx` y `apache2` instalados, activos y con `configTestOk=true`.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: verificación de restauración de backups y proveedor ifupdown

### Objetivo

Cerrar dos huecos del Subplan 03: verificar restauración de backups locales en un entorno temporal aislado y detectar el proveedor `ifupdown` en el inventario de red (Debian).

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `installer/helpers/infraops-backup-helper`: nueva acción `verify <nombre>` que valida rutas del tar, extrae en un directorio temporal aislado, cuenta entradas y limpia el temporal sin tocar el sistema.
- `backend/src/operations/linux/backup.ts`: nueva operación `linux.backup.verify` (1 aprobación, sin rollback, `restoreVerified=true` al completar).
- `backend/src/interfaces/server-connector.ts`, `backend/src/connectors/ssh-connector.ts`: método `verifyLinuxBackup`.
- `backend/src/interfaces/server-connector.ts`, `backend/src/connectors/linux-network.ts`, `backend/src/connectors/winrm-connector.ts`: proveedor `ifupdown` en `servers.linux_network_inventory` detectado por `/etc/network/interfaces` y binario `ifup` (sin depender de que `networking.service` esté activo).
- `installer/helpers/infraops-security-helper`: mensaje de error más claro si un perfil AppArmor (por ejemplo un subperfil) no cambia de modo.
- `backend/test/linux-network.test.mjs`, `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs`: cobertura del nuevo proveedor, operación y catálogo de 95 operaciones.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/guias/MATRIZ_PARIDAD_LINUX_WINDOWS.md`, `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 42 aprobadas, 0 fallidas (catálogo 95 operaciones, `linux.backup.verify`, red ifupdown, runbooks y helpers versionados).
- Validado en vivo en Debian: `providers.ifupdown=true`; `linux.backup.verify` (`89998a51...`) con `restoreVerified=true`; helpers de acceso, energía y web probados mediante operaciones (ver avance superior).

## Avance — 2026-12-30 — Fase 3 / Subplan 03: helpers root versionados y runbooks Linux

### Objetivo

Versionar en el repositorio los helpers root que faltaban (acceso/SSH, energía y web) y añadir runbooks Linux aprobados con las operaciones existentes.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `installer/helpers/infraops-access-helper` (nuevo): `ssh-key state|add|remove` sobre `authorized_keys` de usuarios no críticos y `sudoers-template state|apply|remove` para `service_status`, `service_reload` y `log_readonly` con validación `visudo`.
- `installer/helpers/infraops-power-helper` (nuevo): `state|schedule|cancel` con timer transitorio `infraops-power.timer`/`infraops-power.service` y archivo de estado en `/run`.
- `installer/helpers/infraops-nginx-site` (nuevo): `enable|disable` de sitios nginx con validación de nombre y enlace en `sites-enabled`.
- `installer/helpers/infraops-web-site` (nuevo): `create|remove` de vhosts controlados para nginx y Apache con plantilla fija y enlace habilitado.
- `installer/helpers/infraops-web-engine` (nuevo): `prepare` para nginx (puerto 80), Apache, HAProxy y Caddy con validación de configuración y reinicio del servicio.
- `backend/src/operations/runbooks.ts`: plantillas Linux `linux-firewall-allow-https`, `linux-reload-nginx`, `linux-backup-configs`, `linux-journald-retention-200m` y `linux-scheduled-maintenance-restart`.
- `backend/test/helpers-versioned.test.mjs` (nuevo): verifica que todo helper `/usr/local/sbin/infraops-*` referenciado por el backend exista en `installer/helpers/`.
- `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `bash -n` correcto en los 5 helpers nuevos.
- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: `helpers-versioned` 1/1 y `operations-engine`/`operations` 37/37 correctas.
- Validado en vivo en Debian con sudoers adicionales para `infraops-access-helper`, `infraops-power-helper`, `infraops-nginx-site`, `infraops-web-site` e `infraops-web-engine`: acceso/SSH, energía, sitios nginx/Apache y preparación de servicios web mediante operaciones (ver avance superior).

## Avance — 2026-12-30 — Fase 3 / Subplan 03: validación en vivo Debian 13 y corrección de inventario de red

### Objetivo

Validar InfraOps en un servidor Debian 13 (trixie) adicional como parte del laboratorio multi-distro y corregir diferencias reales detectadas en el inventario de red.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- Servidor Debian registrado en InfraOps: `infraops-debian` (`1a6e0f3c-fdb4-453e-8caa-088e71e22086`, `192.168.243.132`, SSH puerto 22, usuario `camilo`).
- Debian: helpers versionados copiados a `/usr/local/sbin/infraops-*-helper` y sudoers acotado en `/etc/sudoers.d/infraops-helpers` y `/etc/sudoers.d/infraops-ops` (`sshd -T/-t`, `apt-get`, usuarios/grupos, systemd y sysctl); `visudo` OK.
- `backend/src/connectors/linux-network.ts`: `providers.networkd` solo se activa con `ND_ACTIVE=1`; se eliminó el falso positivo por presencia de `networkctl`.
- `backend/test/linux-network.test.mjs` (nuevo): fixtures de Debian con ifupdown (`networkctl` presente sin `systemd-networkd` activo) y de host con proveedores activos.
- `docs/guias/MATRIZ_PARIDAD_LINUX_WINDOWS.md`, `docs/reglas/REGLAS_DESARROLLO.md`, `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 5 aprobadas, 0 fallidas (`linux-network.test.mjs` + `linux-multidistro.test.mjs`).
- `030572c` desplegado en `.130` y revalidado: `servers.linux_network_inventory` en `infraops-debian` devuelve `netplan=false`, `networkManager=false`, `networkd=false` (coherente con `ifupdown` y sin falso positivo por `networkctl`); en `infraops` (Ubuntu) mantiene `netplan=true`, `networkd=true`.
- Inventarios de solo lectura validados en Debian: salud, sistema, red, almacenamiento, seguridad, logs, backups, hardening, servicios web/app, TLS, configuración SSH efectiva y huellas, usuarios/grupos, paquetes, actualizaciones pendientes, tareas programadas, puertos y disco.
- Debian detectado como `Debian GNU/Linux 13 (trixie)`, kernel `6.12.122+deb13-amd64`, `apt-get`, systemd, virt `vmware`; inventario de seguridad: SELinux no disponible, AppArmor disponible/activo con 29 perfiles y `manageable=true` tras instalar `apparmor-utils`.
- Operaciones positivas verificadas en Debian: `linux.logs.journald.retention.set` (`ae4ae4da...` configurado, `d9f1c19a...` retiro), `linux.backup.create`/`remove` (`5da5098c...`/`ed7e46bf...`), `linux.package.install`/`remove` `tree` (`a0778a6a...`/`49e0f0a0...`, versión `2.2.1-1`), `linux.package.install`/`remove` `apparmor-utils` (`48e7f4da...`/`d0f9688d...`/`06467368...`/`7878238b...`, `4.1.0-1`), `linux.package.clean_cache` (`bfa27a35...`), `linux.user.create`/`delete` (`aba44e55...`/`66dbe5bb...`, con home), `linux.group.create`/`delete` (`a4cca71a...`/`dc80586d...`), `linux.cron.job.set` crear/retirar (`def987bc...`/`adfb0ec5...`), `linux.kernel.module.set` cargar/descargar `dummy` (`a1f7c7fa...`/`06bf1e52...`) y `linux.apparmor.profile.set_mode` `sbuild` `complain→enforce→complain` (`4b427703...`/`095596b9...`).
- Preflight negativos correctos en Debian: DNS (`systemd-resolved` inactivo), netplan no disponible, SELinux no habilitado, actualizaciones de seguridad sin pendientes, AppArmor sin `apparmor-utils`; firewall sin backend (`ufw`/`firewalld` no instalados), cuotas sin `quota`, Samba/NFS y LVM no disponibles.
- Hallazgos de laboratorio: `linux.group.create` con el mismo nombre que un usuario recién creado choca con su grupo privado en Debian (`El grupo ya existe`); `aa-complain man_filter` (subperfil) no cambió el modo verificable y la operación revirtió a `enforce` sin dejar cambios; aprobar en paralelo el retiro de `apparmor-utils` y el revert del perfil provocó fallo de preflight por dependencia (se resolvió reinstalando `apparmor-utils`, revirtiendo `sbuild` y retirando el paquete en secuencia).
- Limpieza final: 0 operaciones activas confirmadas tras el despliegue; sin usuario, grupo, cron, backup, paquete de prueba ni override journald; `sbuild` en `complain`; módulo `dummy` descargado; `apparmor.manageable=false`; quedan instalados helpers y sudoers para operar el servidor.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: despliegue TLS gestionado

### Objetivo

Desplegar certificado y clave privada TLS de forma segura con helper root, SFTP temporal, cifrado en reposo y rollback.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: capability `linux.tls`, `LinuxTlsCertificateState` y `LinuxTlsConnector`.
- `backend/src/connectors/ssh-connector.ts`: subida SFTP temporal 0600, validación, deploy/restore vía `/usr/local/sbin/infraops-tls-helper`.
- `installer/helpers/infraops-tls-helper` (nuevo): `state|install|restore`; valida PEM, coincidencia de clave pública con openssl, backup y permisos root.
- `backend/src/operations/linux/tls.ts` (nuevo): `linux.tls.certificate.set` (crítica, 2 aprobaciones, rollback, `secretParams: ["privateKey"]`).
- `backend/src/operations/catalog.ts`: catálogo ampliado de 93 a 94 operaciones.
- `backend/test/operations.test.mjs`, `operations-lifecycle.test.mjs`, `connector-capabilities.test.mjs`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 37 aprobadas, 0 fallidas (incluye redacción de clave privada en params).
- Helper `/usr/local/sbin/infraops-tls-helper` y sudoers instalados; `25590c2` desplegado en `.130` (catálogo 94 operaciones).
- Validado en vivo: preview con certificado no PEM rechazado (“El certificado debe estar en formato PEM.”); prueba negativa `linux.tls.certificate.set` `tls_bad_demo` (`df23ce86-ca74-4729-a9c3-5f8a36383a29`, 2/2 aprobaciones) con PEM de cabeceras válidas pero contenido inválido → `failed`, `errorDetail: "certificado x509 invalido"`, `rollback: "succeeded"`; preview posterior `before=absent` (sin archivos gestionados) y 0 operaciones activas. El despliegue positivo con certificado/clave reales queda cubierto por pruebas y pendiente de un caso de uso con certificado válido.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: inventario TLS Linux

### Objetivo

Ampliar la cobertura web con inventario TLS de certificados y listeners activos en 443/8443/9443.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: tipos `LinuxTlsListener`/`LinuxTlsInventory`; `getLinuxTlsInventory` en `ServerInventoryConnector`.
- `backend/src/connectors/linux-tls.ts` (nuevo): comando y parser de listeners TLS.
- `backend/src/connectors/ssh-connector.ts`: combina `listCertificates` con listeners TLS.
- `backend/src/connectors/winrm-connector.ts`: stub `supported:false`.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: `servers.linux_tls_inventory`.
- `backend/test/linux-tls.test.mjs` (nuevo), `capabilities.test.mjs`, `mcp-diagnostics.test.mjs`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 9 aprobadas, 0 fallidas.
- `270f5f4` desplegado y validado en `.130`: `servers.linux_tls_inventory` → `supported=true`, 1 certificado (`/etc/ssl/certs/ssl-cert-snakeoil.pem`, `CN=infraops`, vence `2036-12-27`, 3649 días restantes) y 0 listeners TLS activos en 443/8443/9443 (nginx sirve solo HTTP en 80). Queda pendiente la gestión de vhosts TLS (carga/renovación de certificados/claves).

## Avance — 2026-12-30 — Fase 3 / Subplan 03: multi-distro y CI

### Objetivo

Agregar pipeline CI y fixtures de compatibilidad multi-distro (Debian, Rocky, AlmaLinux, SUSE) para detección de sistema/gestor de paquetes, actualizaciones pendientes y firewalld.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `.github/workflows/ci.yml` (nuevo): `pnpm install --frozen-lockfile`, `pnpm build`, `pnpm lint`, `pnpm test` con Node 24 y `OPENSSL_BIN=/usr/bin/openssl`.
- `backend/test/linux-multidistro.test.mjs` (nuevo): fixtures Debian/Rocky/AlmaLinux/openSUSE para `parseLinuxSystemInventory`; actualizaciones `apt`/`dnf`/`zypper` y estado `firewalld`.
- `docs/guias/MATRIZ_PARIDAD_LINUX_WINDOWS.md`.

### Resultado y validación

- Pruebas dirigidas: 3 aprobadas, 0 fallidas.
- `pnpm lint`: correcto.
- Pendiente: ejecución real en laboratorios Debian/Rocky/Alma/SUSE (solo `.130` Ubuntu validado en vivo).

## Avance — 2026-12-30 — Fase 3 / Subplan 03: servicios web de aplicación Linux

### Objetivo

Ampliar la cobertura web con inventario y recarga controlada de `php-fpm`, `postgresql`, `mysql`/`mariadb` y `redis-server`.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: capability `linux.apps`, tipos `LinuxAppServiceName`, `LinuxAppServiceState`, `LinuxAppsInventory`, `LinuxAppsConnector`; `getLinuxAppsInventory` en `ServerInventoryConnector`.
- `backend/src/connectors/linux-apps.ts` (nuevo): comando y parsers de inventario.
- `backend/src/connectors/ssh-connector.ts`: inventario y recarga mediante `/usr/local/sbin/infraops-app-helper`.
- `backend/src/connectors/winrm-connector.ts`: stub `supported:false`.
- `installer/helpers/infraops-app-helper` (nuevo): `reload|restart` con validación de unidad activa y `php-fpm -t`.
- `backend/src/operations/linux/apps.ts` (nuevo): `linux.app_service.reload` (reversible, 1 aprobación, rollback `restart`).
- `backend/src/operations/catalog.ts`: catálogo ampliado de 92 a 93 operaciones.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: `servers.linux_app_services_inventory`.
- `backend/test/operations.test.mjs`, `operations-lifecycle.test.mjs`, `capabilities.test.mjs`, `mcp-diagnostics.test.mjs`, `connector-capabilities.test.mjs`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 45 aprobadas, 0 fallidas.
- Helper `/usr/local/sbin/infraops-app-helper` y sudoers instalados; `7986dc3` desplegado en `.130` (catálogo 93 operaciones; se corrigió el script de inventario uniendo líneas con `\n`).
- Validado en vivo: `servers.linux_app_services_inventory` → `supported=true`, `php-fpm`, `postgresql`, `mysql`, `mariadb` y `redis-server` todos `installed=false`/`active=false`; preflight de `linux.app_service.reload` rechaza cada servicio con “El servicio <x> no está instalado en el servidor”. Al no haber servicios de aplicación instalados en `.130`, la recarga positiva queda pendiente de un host con php-fpm/base de datos.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: hardening y matriz de paridad

### Objetivo

Añadir inventario de hardening Linux de solo lectura y documentar la matriz de paridad Linux/Windows con diferencias justificadas.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: tipo `LinuxHardeningInventory` y `getLinuxHardeningInventory` en `ServerInventoryConnector`.
- `backend/src/connectors/linux-hardening.ts` (nuevo): comando fijo de solo lectura y parser puro.
- `backend/src/connectors/ssh-connector.ts`: `getLinuxHardeningInventory`.
- `backend/src/connectors/winrm-connector.ts`: stub `supported:false`.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: `servers.linux_hardening_inventory`.
- `backend/test/linux-hardening.test.mjs` (nuevo), `backend/test/capabilities.test.mjs`, `backend/test/mcp-diagnostics.test.mjs`.
- `docs/guias/MATRIZ_PARIDAD_LINUX_WINDOWS.md` (nuevo), `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 9 aprobadas, 0 fallidas.
- `23688dd` desplegado en `.130`; validado `servers.linux_hardening_inventory`: `supported=true`, UID 0 solo `root`, 14 entradas sudoers, 21 SUID/SGID, 22 servicios PAM, `login.defs` (`PASS_MAX_DAYS=99999`, `PASS_MIN_DAYS=0`, `PASS_WARN_AGE=7`, `ENCRYPT_METHOD=YESCRYPT`), permisos correctos (`/etc/shadow 640 root:shadow`, `/etc/passwd 644 root:root`, `/etc/ssh/sshd_config 644 root:root`, `/etc/sudoers 440 root:root`), servicios `apparmor=true`, `ufw=true`, `fail2ban/auditd/selinux=false`. Los campos SSH salieron `null` porque `sshd -T` requiere root; corregido en `535c1db` (`sudo -n /usr/sbin/sshd -T`) y revalidado: `permitrootlogin=prohibit-password`, `passwordauthentication=yes`, `pubkeyauthentication=yes`, `x11forwarding=yes`, `maxauthtries=6`, `permitemptypasswords=no`. Matriz de paridad documentada; ejecución real multi-distro/CI pendiente de laboratorios adicionales.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: backups locales y scripts Linux

### Objetivo

Implementar backups locales Linux por perfiles fijos con verificación de integridad y retiro aprobado; los scripts firmados se apoyan en los runbooks versionados existentes.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: capability `linux.backup`, tipos `LinuxBackupInventory`/`LinuxBackupState`/`LinuxBackupConnector`; `getLinuxBackupInventory` en `ServerInventoryConnector`.
- `backend/src/connectors/linux-backup.ts` (nuevo): parsers de inventario y estado.
- `backend/src/connectors/ssh-connector.ts`: operaciones de backup vía `/usr/local/sbin/infraops-backup-helper`.
- `backend/src/connectors/winrm-connector.ts`: stub `supported:false` de inventario de backups.
- `installer/helpers/infraops-backup-helper` (nuevo): `inventory|state|create|remove`.
- `backend/src/operations/linux/backup.ts` (nuevo): `linux.backup.create` (reversible, 1 aprobación) y `linux.backup.remove` (1 aprobación, sin rollback).
- `backend/src/operations/catalog.ts`: catálogo ampliado de 90 a 92 operaciones.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: `servers.linux_backup_inventory`.
- `backend/test/operations.test.mjs`, `operations-lifecycle.test.mjs`, `capabilities.test.mjs`, `mcp-diagnostics.test.mjs`, `connector-capabilities.test.mjs`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 45 aprobadas, 0 fallidas.
- Helper `/usr/local/sbin/infraops-backup-helper` y sudoers instalados; `06248b3` desplegado en `.130` (catálogo 92 operaciones).
- Validado en vivo: `servers.linux_backup_inventory` → `supported=true`, `available=true`, directorio `/var/backups/infraops`, 0 backups iniciales; `linux.backup.create` `rt_configs_demo` (`4fd3f47f-a120-44f9-b569-d6511c32dfe6`, 1/1 aprobación) → `succeeded`, `verified=true`, archivo `/var/backups/infraops/rt_configs_demo.tar.gz` de 37.422 bytes, SHA-256 `34c2b397...7b1c5a`, `valid=true`; retiro `linux.backup.remove` (`5a03016b-f330-403e-b57f-6fbd99a1978b`, 1/1) → `succeeded`, `verified=true`, `present → absent`; inventario final 0 backups y 0 operaciones activas.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: logs y diagnóstico Linux

### Objetivo

Añadir inventario de `journald`/`rsyslog`/archivos de log y retención configurable de journald con aprobación y rollback.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: capability `linux.logs`, tipos `LinuxLogInventory`/`LinuxJournaldRetentionState`/`LinuxLogsConnector`; `getLinuxLogInventory` en `ServerInventoryConnector`.
- `backend/src/connectors/linux-logs.ts` (nuevo): comando de inventario y parsers puros.
- `backend/src/connectors/ssh-connector.ts`: inventario y retención vía `/usr/local/sbin/infraops-log-helper`.
- `backend/src/connectors/winrm-connector.ts`: stub `supported:false` de inventario de logs.
- `installer/helpers/infraops-log-helper` (nuevo): `state|set|clear`.
- `backend/src/operations/linux/logs.ts` (nuevo): `linux.logs.journald.retention.set` (reversible, 1 aprobación, rollback).
- `backend/src/operations/catalog.ts`: catálogo ampliado de 89 a 90 operaciones.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: `servers.linux_log_inventory`.
- `backend/test/operations.test.mjs`, `operations-lifecycle.test.mjs`, `capabilities.test.mjs`, `mcp-diagnostics.test.mjs`, `connector-capabilities.test.mjs`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 45 aprobadas, 0 fallidas.
- Helper `/usr/local/sbin/infraops-log-helper` y sudoers instalados; `006f199` desplegado con fixes de cron `f140ce5`/`71ffff6` (catálogo 90 operaciones).
- Validado en vivo: `servers.linux_log_inventory` → journald/rsyslog activos, uso 56M, 8 archivos permitidos (6 existentes); preflight de cron con `root` ahora rechazado correctamente.
- Retención journald: dos intentos fallidos seguros (`0a53fce5-...`, `b195a54e-...`) por bugs del helper (`valid_content` y newline final), corregidos en `ec55bbe` y `fc8618b`; intento final `linux.logs.journald.retention.set` `200M` (`b264366d-82a9-44e1-9b8b-5bfc61d88dd6`, 1/1 aprobación) → `succeeded`, `verified=true`; inventario confirma `systemMaxUse="200M"`; retiro `maxUse:null` (`aca26f4b-b44f-41e0-9e50-85aa90e6ddf7`, 1/1) → `succeeded`, `verified=true`, `journaldRetentionState=default`; inventario final `systemMaxUse=null`, 0 operaciones activas.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: cron jobs Linux

### Objetivo

Cerrar el bloque Systemd/kernel con gestión aprobada de trabajos cron en `/etc/cron.d/infraops-<nombre>`, con validación estricta y rollback.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: capability `linux.cron`, tipos `LinuxCronJobState`/`LinuxCronConnector`.
- `backend/src/connectors/ssh-connector.ts`: métodos de cron vía `/usr/local/sbin/infraops-cron-helper`.
- `installer/helpers/infraops-cron-helper` (nuevo): `state|set|restore` con validación de nombre, schedule, usuario no root y comando absoluto sin metacaracteres.
- `backend/src/operations/linux.ts`: `linux.cron.job.set` (crítica, 2 aprobaciones, rollback).
- `backend/src/operations/catalog.ts`: catálogo ampliado de 88 a 89 operaciones.
- `backend/test/operations.test.mjs`, `operations-lifecycle.test.mjs`, `connector-capabilities.test.mjs`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 37 aprobadas, 0 fallidas.
- Helper `/usr/local/sbin/infraops-cron-helper` y sudoers instalados; `4b8d011` desplegado en `.130` (catálogo 89 operaciones).
- Validado en vivo: preview rechazó comando con metacaracteres; se detectó y corrigió en `f140ce5` que el preflight dejaba pasar `root` (pendiente de despliegue). Primer intento (`db04290c-ee81-40f7-a26b-13399000c48a`) falló con `errorDetail: "expresion cron no valida"` por globbing del `*` en el helper y revirtió correctamente; corregido en `71ffff6` y helper actualizado. Intento final: `linux.cron.job.set` `demo_rt2` (`7c4deedf-a9a4-499e-9d6d-ec58b4546445`, 2/2 aprobaciones) → `succeeded`, `verified=true`, `absent → present`; retiro (`370b328c-06dc-47e1-9d3b-e3ed1449a690`, 2/2 aprobaciones) → `succeeded`, `verified=true`, `present → absent`; preview final `before=absent` y 0 operaciones activas. Bloque Systemd/kernel completo.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: systemd y kernel avanzados

### Objetivo

Añadir enmascarado/desenmascarado de unidades systemd, soporte de timers/sockets y carga/descarga controlada de módulos de kernel con allowlist y rollback.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: `SystemdUnitMaskedState`, métodos `getSystemdUnitMaskedState`/`setSystemdUnitMasked`, capability `linux.kernel`, `LinuxKernelModuleState` y `LinuxKernelConnector`.
- `backend/src/connectors/ssh-connector.ts`: mask/unmask vía `systemctl`, validator de unidades `.service/.timer/.socket`, métodos de módulos vía `/usr/local/sbin/infraops-kernel-helper`.
- `installer/helpers/infraops-kernel-helper` (nuevo): `module-state|module-load|module-unload` con allowlist de 10 módulos y verificación en `/sys/module`.
- `backend/src/operations/linux.ts`: `linux.systemd.unit.set_masked` y `linux.kernel.module.set` (críticas, 2 aprobaciones, rollback); schema de unidades ampliado a `.timer/.socket`.
- `backend/src/operations/catalog.ts`: catálogo ampliado de 86 a 88 operaciones.
- `backend/test/operations.test.mjs`, `operations-lifecycle.test.mjs`, `connector-capabilities.test.mjs`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas: 37 aprobadas, 0 fallidas.
- Helper `/usr/local/sbin/infraops-kernel-helper` y sudoers instalados (incluye `mask`/`unmask`); `b309600` desplegado en `.130` (catálogo 88 operaciones).
- Validado en vivo: `linux.systemd.unit.set_masked` `haproxy.service` `false → true` (`3b74ac4a-20fb-49a2-a73d-df9db95b4844`, 2/2 aprobaciones) → `succeeded`, `verified=true`; reversión `true → false` (`da472211-92c8-4dc7-91eb-edec0af8a1f1`, 2/2) → `succeeded`, `verified=true`; `linux.kernel.module.set` `dummy` `false → true` (`88cd9d68-3c61-4601-b2cb-db746cb0b8ae`, 2/2) → `succeeded`, `verified=true`; reversión `true → false` (`53e145ed-4a3a-426d-97b5-8cb58610efb6`, 2/2) → `succeeded`, `verified=true`. Previews finales `before=false` y 0 operaciones activas. Pendiente del bloque: cron jobs.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: red Linux (inventario y DNS)

### Objetivo

Iniciar el bloque de red Linux con inventario de interfaces/rutas/DNS/proveedores y configuración aprobada de DNS vía systemd-resolved, con helper root y rollback.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: capability `linux.network`, tipos `LinuxNetworkInventory`, `LinuxNetworkDnsState`, `LinuxNetworkConnector`; `getLinuxNetworkInventory` en `ServerInventoryConnector`.
- `backend/src/connectors/linux-network.ts` (nuevo): comando de inventario y parsers puros.
- `backend/src/connectors/ssh-connector.ts`: implementación de inventario y DNS mediante `/usr/local/sbin/infraops-network-helper`.
- `backend/src/connectors/winrm-connector.ts`: stub `supported:false` de inventario de red.
- `installer/helpers/infraops-network-helper` (nuevo): helper root versionado (`dns-state`, `dns-set`, `dns-clear`).
- `backend/src/operations/linux/network.ts` (nuevo): `linux.network.dns.set` y `linux.network.route.set` (críticas, 2 aprobaciones, rollback).
- `backend/src/operations/catalog.ts`: catálogo ampliado de 82 a 84 operaciones.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: `servers.linux_network_inventory`.
- `backend/test/operations.test.mjs`, `operations-lifecycle.test.mjs`, `capabilities.test.mjs`, `mcp-diagnostics.test.mjs`, `connector-capabilities.test.mjs`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas tras añadir `linux.network.route.set`: 33 aprobadas, 0 fallidas; `pnpm lint` correcto.
- Helper `/usr/local/sbin/infraops-network-helper` y sudoers instalados; `fefde04` desplegado en `.130` (catálogo 84 operaciones).
- Validado en vivo: `servers.linux_network_inventory` → `supported=true`, interfaces `lo` (loopback) y `ens33` (ethernet, UP), 2 direcciones IPv4, 3 rutas, DNS `127.0.0.53`, proveedores netplan/networkd activos y NetworkManager ausente; preflight DNS `default → configured`; `linux.network.route.set` rechazó `0.0.0.0/0` por política.
- `linux.network.route.set` agregar `10.20.0.0/16` vía `192.168.243.2` por `ens33` (`527e7575-81f4-461b-9264-517fd332882f`, 2/2 aprobaciones) → `succeeded`, `verified=true`, inventario confirmó `10.20.0.0/16 via 192.168.243.2 dev ens33`; retiro (`9145ff7a-04c7-4060-aca2-57b6735d3df2`, 2/2 aprobaciones) → `succeeded`, `verified=true`; inventario final sin la ruta y 0 operaciones activas. DNS no se modificó (solo preflight).
- Añadido `linux.network.netplan.apply` y `linux.network.netplan.confirm` (catálogo 86 operaciones): `/etc/netplan/90-infraops-<nombre>.yaml` con `netplan generate`, rollback automático vía `systemd-run` y confirmación; soporta YAML netplan de VLAN/bond/bridge. Pruebas dirigidas 33/33 y lint correctos.
- `5db70a3` desplegado en `.130` (helper de red actualizado): preview de netplan `absent → pending` con 2 aprobaciones; prueba negativa con YAML inválido (`e867c991-e126-4057-bc49-9b7d02df2676`, 2/2 aprobaciones) → `failed`, `errorDetail: "netplan generate rechazo la configuracion"`; sin cambio de red, preview posterior confirma `before=absent` y 0 operaciones activas. Queda pendiente NetworkManager/`ifcfg` fuera de netplan.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: almacenamiento local Linux

### Objetivo

Implementar almacenamiento local Linux: inventario de montajes/fstab/LVM, creación y eliminación de LV y snapshots LVM, entrada fstab con montaje/desmontaje, `mkfs` crítico y expansión online de filesystem.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: capability `linux.storage`, tipos `LinuxStorageInventory`, `LinuxLvmLvState`, `LinuxFstabState`, `LinuxMkfsState`, `LinuxFsState`, `LinuxStorageConnector`; `getLinuxStorageInventory` en `ServerInventoryConnector`.
- `backend/src/connectors/linux-storage.ts` (nuevo): comando de inventario y parsers puros.
- `backend/src/connectors/ssh-connector.ts`: implementación de `linux.storage` mediante `/usr/local/sbin/infraops-storage-helper`.
- `backend/src/connectors/winrm-connector.ts`: stub `supported:false` de inventario de almacenamiento.
- `installer/helpers/infraops-storage-helper` (nuevo): helper root versionado (`inventory`, `lvm-lv-*`, `lvm-snapshot-*`, `fstab-*`, `mkfs-*`, `fs-*`).
- `backend/src/operations/linux/storage.ts` (nuevo): `linux.lvm.lv.create`, `linux.lvm.lv.remove`, `linux.lvm.snapshot.create`, `linux.lvm.snapshot.remove`, `linux.fstab.entry.set`, `linux.fs.mkfs`, `linux.fs.expand`.
- `backend/src/operations/catalog.ts`: catálogo ampliado de 75 a 82 operaciones.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: `servers.linux_storage_inventory`.
- `backend/test/linux-storage.test.mjs` (nuevo), `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs`, `backend/test/capabilities.test.mjs`, `backend/test/mcp-diagnostics.test.mjs`, `backend/test/connector-capabilities.test.mjs`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`, `docs/planes/PLAN_SUB_03_LINUX_Y_SERVICIOS_SERVIDOR.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test` completo: 188 pruebas totales, 183 aprobadas, 0 fallidas y 5 omitidas.
- Helper `/usr/local/sbin/infraops-storage-helper` y sudoers instalados; `8132ffc` desplegado en `.130` (catálogo 82 operaciones).
- Validado en vivo: `servers.linux_storage_inventory` devolvió `supported=true`, 30 montajes, 3 entradas `fstab`, LVM disponible con 1 PV, 1 VG y 1 LV (raíz `/dev/mapper/ubuntu--vg-ubuntu--lv`, ext4); preflight negativos correctos: `linux.lvm.lv.create` y `linux.lvm.snapshot.create` con VG inexistente rechazados (“LVM no está disponible o el VG no existe”), `linux.fs.mkfs` dispositivo inexistente rechazado (“El dispositivo de bloque no existe”), `linux.fs.expand` punto no montado rechazado, `linux.fstab.entry.set` punto de montaje prohibido rechazado. No se ejecutaron operaciones destructivas sobre los discos/LVM reales de `.130`.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: archivos y permisos Linux (bloque 2.5)

### Objetivo

Completar archivos y permisos Linux con ACL POSIX, cuotas de disco y recursos compartidos Samba/NFS, con inventario, preflight, aprobaciones, verificación y rollback.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: capability `linux.files`, tipos `LinuxFileAclState`, `LinuxQuotaInventory`, `LinuxQuotaState`, `LinuxSharesInventory`, `LinuxNfsExportState`, `LinuxSambaShareState` y `LinuxFilesConnector`; `getLinuxQuotaInventory`/`getLinuxSharesInventory` en `ServerInventoryConnector`.
- `backend/src/connectors/linux-fs.ts` (nuevo): comandos y parsers puros de ACL, cuotas, NFS, Samba y shares.
- `backend/src/connectors/ssh-connector.ts`: implementación de `linux.files` vía `/usr/local/sbin/infraops-fs-helper`.
- `backend/src/connectors/winrm-connector.ts`: stubs `supported:false` de inventarios de cuotas y shares.
- `installer/helpers/infraops-fs-helper` (nuevo): helper root versionado para ACL (`acl-state|set|restore`), cuotas (`quota-inventory|state|set`), NFS (`nfs-state|set|remove`), Samba (`samba-state|set|remove`) y `shares-inventory`.
- `backend/src/operations/linux/files.ts` (nuevo): `linux.file.acl.set`, `linux.quota.set`, `linux.nfs.export.set`, `linux.samba.share.set` (críticas, 2 aprobaciones, rollback).
- `backend/src/operations/catalog.ts`: catálogo ampliado de 70 a 74 operaciones.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: `servers.linux_quota_inventory` y `servers.linux_shares_inventory`.
- `backend/src/operations/linux/packages.ts`: `acl` añadido a la allowlist integrada.
- `backend/src/operations/engine.ts`: conserva `ValidationError` de `readState` (p. ej. rutas fuera de `fileRoots`) en lugar de convertirlo en `ConnectorError`.
- `backend/test/linux-files.test.mjs` (nuevo), `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs`, `backend/test/capabilities.test.mjs`, `backend/test/mcp-diagnostics.test.mjs`, `backend/test/connector-capabilities.test.mjs`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`, `docs/planes/PLAN_SUB_03_LINUX_Y_SERVICIOS_SERVIDOR.md`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test` completo: 187 pruebas totales, 182 aprobadas, 0 fallidas y 5 omitidas (antes de añadir `linux.file.acl.remove`; pruebas dirigidas posteriores 35/35 y lint correctos).
- Desplegado `dc74857` en `.130`: `servers.linux_quota_inventory` → `supported=false`; `servers.linux_shares_inventory` → `supported=true` con Samba/NFS no disponibles; preflight negativos correctos para ACL, cuota, NFS y Samba.
- Instalado `acl` vía `linux.package.install` (`a9124091-1191-461e-b427-d85c63e762a9`, 1/1 aprobación) → `succeeded`, versión `2.3.2-2`.
- `linux.file.acl.set` `/var/www/html/index.html` entrada `user:www-data:r--` (`03ad8e62-ebfe-4441-aa5c-715271440cee`, 2/2 aprobaciones) → `succeeded`, `verified=true`, `not_applied → applied`; `get_permissions` mostró `user:www-data:r--` (se corrigió además el parseo de `stat` para Linux, pendiente de desplegar).
- Añadido `linux.file.acl.remove` y acción `acl-remove` al helper versionado (`3fd2f7f`, catálogo 75 operaciones). Desplegado en `.130`: `servers.get_permissions` corregido devuelve `owner/group/mode` y ACL reales; `linux.file.acl.remove` `/var/www/html/index.html` quitar `user:www-data` (`0724ee3a-1866-49c1-93f7-389637f4b710`, 2/2 aprobaciones) → `succeeded`, `verified=true`, `present → absent`; `servers.get_permissions` final ya no muestra `user:www-data` y no quedan operaciones activas. Bloque 2.5 validado en vivo (ACL) y preflight negativos de cuotas/NFS/Samba; estas herramientas no están instaladas en `.130`.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: seguridad Linux SELinux y AppArmor

### Objetivo

Implementar el bloque de seguridad del host Linux: inventario de SELinux/AppArmor y operaciones aprobadas para cambiar modo/booleanos SELinux y modo de perfiles AppArmor, con preflight, verificación y rollback.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: capability `linux.security`, tipos `LinuxSecurityInventory`, `LinuxSelinuxModeState`, `LinuxSelinuxBooleanState`, `LinuxApparmorProfileState` y `LinuxSecurityConnector`; `getLinuxSecurityInventory` en `ServerInventoryConnector`.
- `backend/src/connectors/linux-security.ts` (nuevo): comando de inventario, allowlist `linuxSelinuxBooleans`, validador y parser puro `parseLinuxSecurityInventory`.
- `backend/src/connectors/ssh-connector.ts`: implementación de `getLinuxSecurityInventory` y estados/cambios de SELinux/AppArmor vía `/usr/local/sbin/infraops-security-helper`.
- `backend/src/connectors/winrm-connector.ts`: stub `getLinuxSecurityInventory` con `supported:false`.
- `backend/src/operations/linux/security.ts` (nuevo): `linux.selinux.mode.set`, `linux.selinux.boolean.set`, `linux.apparmor.profile.set_mode` (críticas, 2 aprobaciones, rollback).
- `backend/src/operations/catalog.ts`: catálogo ampliado de 67 a 70 operaciones.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: `linuxSecurityInventory` y tool MCP `servers.linux_security_inventory`.
- `backend/test/linux-security.test.mjs` (nuevo), `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs`, `backend/test/capabilities.test.mjs`, `backend/test/mcp-diagnostics.test.mjs`, `backend/test/connector-capabilities.test.mjs`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`, `docs/planes/PLAN_SUB_03_LINUX_Y_SERVICIOS_SERVIDOR.md`.
- Helper pendiente de bootstrap en `.130`: `/usr/local/sbin/infraops-security-helper`.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- Pruebas dirigidas (`linux-security.test.mjs`, `operations.test.mjs`, `capabilities.test.mjs`, `mcp-diagnostics.test.mjs`, `operations-lifecycle.test.mjs`, `connector-capabilities.test.mjs`): 47 aprobadas, 0 fallidas (antes de la suite completa final).
- Bootstrap del helper y regla sudoers `/usr/local/sbin/infraops-security-helper *` realizados; backend desplegado (`1faf237`).
- Validado en vivo: `servers.linux_security_inventory` devolvió `selinux.available=false` y AppArmor disponible/habilitado con 112 perfiles; `linux.selinux.mode.set` y `linux.selinux.boolean.set` rechazaron en preflight por SELinux no habilitado.
- Intento AppArmor inicial (`1db166a2-dbcd-4b01-86fc-5512d280bd69`, perfil `who` `enforce→complain`, 2 aprobaciones): falló con `aa-complain no esta disponible`; la verificación posterior confirmó que el perfil siguió en `enforce` (sin cambio real). Corrección en `5486100` + helper versionado `3ecc8c4`: `apparmor.manageable` en inventario/estado, preflight que rechaza si faltan `aa-enforce`/`aa-complain`, y `apparmor-utils` en la allowlist integrada de `linux.package.install`.
- Validación en vivo final 3F: helper actualizado y desplegado; `linux.package.install` `apparmor-utils` (`ee0b5af3-af31-4837-a503-1961869ec144`, 1/1 aprobación) → `succeeded`, `verified=true`, versión `5.0.2-0ubuntu1~26.04.1`; `servers.linux_security_inventory` → `apparmor.manageable=true`, 112 perfiles, SELinux no disponible; `linux.apparmor.profile.set_mode` `who` `enforce→complain` (`b8b13066-bfd3-4e25-a12f-9ac071c066b5`, 2/2 aprobaciones) → `succeeded`, `verified=true`; reversión `complain→enforce` (`00952284-68ad-4f6c-8ef2-204a382e612d`, 2/2 aprobaciones) → `succeeded`, `verified=true`. Inventario final confirma `who=enforce` y 0 operaciones activas.

## Avance — 2026-12-30 — Plataforma / Tiempo real WebSocket en todo el panel

### Objetivo

Incorporar un canal WebSocket de tiempo real (`/api/events`) completo y seguro para que el panel se sincronice automáticamente sin recargar, con autenticación por sesión humana, filtrado por permisos y alcance, reproducción tras reconexión, heartbeat, control de tasa, indicador de estado y avisos locales de operaciones.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `contracts/src/index.ts`: `realtimeTopics`, `RealtimeEvent` y estado de conexión compartidos.
- `backend/src/realtime/hub.ts` (nuevo), `visibility.ts`, `events.ts`, `audit.ts`: bus con secuencia/buffer/replay, autorización y visibilidad por tema/permiso/alcance/propiedad, publicación de operaciones/acciones/archivos e instrumentación de auditoría y cloud.
- `backend/src/controllers/websocket-router.ts` (nuevo), `realtime-controller.ts` (nuevo), `terminal-controller.ts`, `index.ts`: enrutador único de upgrades, gateway `/api/events` y refactor compatible de la terminal.
- `backend/src/app.ts`, `backend/src/start.ts`: hub compartido entre app y worker, repositorios instrumentados y gateways montados/cerrados ordenadamente.
- `backend/src/operations/engine.ts`, `backend/src/services/infrastructure-service.ts`, `backend/src/services/file-changes.ts`: publicación de eventos y autorización de conexión de tiempo real.
- `backend/test/realtime.test.mjs` (nuevo), `backend/test/operations-engine.test.mjs`.
- `frontend/src/realtime.ts` (nuevo), `frontend/src/providers/realtime-context.ts`, `frontend/src/providers/RealtimeProvider.tsx`, `frontend/src/hooks/useRealtime.ts`.
- `frontend/src/hooks/useRevision.ts`, `useQuery.ts`, `usePanelResource.ts`, `useApprovals.ts`, `useCloudApprovals.ts`, `useCloudInventory.ts`, `useInventory.ts`, `useMcpAccess.ts`, `useUserPolicies.ts`, `useFileRoots.ts`, `useServerDetails.ts`, `frontend/src/hooks/index.ts`.
- `frontend/src/routes/session.tsx`, `frontend/src/routes/panel.tsx`, `frontend/src/templates/DashboardLayout.tsx`, `frontend/src/pages/OperationsHistoryPage.tsx`, `frontend/src/organisms/ServerHistory.tsx`, `frontend/src/organisms/WebPagePublisher.tsx`, `frontend/src/pages/OperationWindowsPage.tsx`, `CertificatesPage.tsx`, `PermissionsPage.tsx`, `RolePermissionsPage.tsx`.
- `frontend/test/realtime.test.mjs` (nuevo).
- `docs/guias/GUIA_TIEMPO_REAL.md` (nueva), `docs/planes/PLAN_TIEMPO_REAL_WEBSOCKET.md` (nuevo, ignorado por git), `docs/reglas/REGLAS_DESARROLLO.md`, `docs/guias/MANUAL_USUARIO.md`, `README.md`.

### Resultado y validación

- `pnpm build` (contracts, backend y frontend): correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 183 pruebas totales, 178 aprobadas, 0 fallidas y 5 omitidas.
- Pruebas nuevas: `backend/test/realtime.test.mjs` (auth/origen/query, temas permitidos, entrega filtrada por tema/permiso/alcance/propiedad, replay/resync, límites de mensajes/tasa/conexiones, expiración de sesión 4401, instrumentación de auditoría y cloud), `frontend/test/realtime.test.mjs` (endpoint ws/wss, backoff con jitter, parser de mensajes), más ciclo real de operaciones en `operations-engine.test.mjs`.
- Características: indicador de estado en cabecera (`Tiempo real`/`Reconectando`/`Sin tiempo real`), refresco automático de aprobaciones, trabajos, servidores, cloud, usuarios, permisos, configuración, auditoría y detalle de servidor; notificaciones locales de operaciones; `useQuery`/`usePanelResource` conservan datos mientras revalidan; reconexión con `since` y `resync`; heartbeat y `4401`.
- Desplegado en `.130` (`255be3c`): `/api/events` sin cookie respondió `401`, con `Origin` incorrecto `403`, con query string `400` y ruta desconocida `404`; `/api/terminal` sin cookie respondió `401` (enrutador de upgrades compartido operativo). El bundle servido `assets/index-CoBpZH_S.js` contiene `/api/events`, `Tiempo real`, `Reconectando`, `Sin tiempo real` y `user.updated`.
- Validado visualmente por el usuario: indicador verde **Tiempo real** visible y solicitudes/aprobaciones actualizadas en vivo. Prueba funcional: `linux.group.create` `rt_ws_demo` (`456f05b9-ba7c-4b22-b372-eddcdc00c448`, 1/1 aprobación) → `succeeded`, `verified=true`, `absent → present`; reversión `linux.group.delete` (`d87a30cf-a42c-4b4e-bb8a-ec3b6ecc5df4`, 2/2 aprobaciones) → `succeeded`, `verified=true`, `present → absent`; `servers.list_system_users` confirma que `rt_ws_demo` no existe y no quedan operaciones activas.

## Avance — 2026-12-30 — Fase 3 / Subplan 03: energía controlada Linux y verificación de retorno

### Objetivo

Implementar reinicio/apagado diferido con aviso, cancelación y rollback en Linux, y extender `servers.reboot_verification` a Linux usando `bootTime` del inventario.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (commit `496c585`).
- `backend/src/interfaces/server-connector.ts`: capability `linux.power` y tipos `LinuxPowerAction`, `LinuxPowerState`, `LinuxPowerConnector`.
- `backend/src/connectors/ssh-connector.ts`: `getLinuxPowerState`, `scheduleLinuxPower`, `cancelLinuxPower` mediante `/usr/local/sbin/infraops-power-helper` (timer transitorio `infraops-power.timer`).
- `backend/src/connectors/linux-inventory.ts`: `bootTime` en ISO UTC.
- `backend/src/operations/linux/power.ts` (nuevo): `linux.power.schedule` (crítica, 2 aprobaciones, rollback cancela) y `linux.power.cancel`.
- `backend/src/operations/catalog.ts`: catálogo ampliado de 65 a 67 operaciones.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: `verifyReboot` soporta Linux y Windows.
- `backend/test/operations.test.mjs`, `backend/test/operations-engine.test.mjs`, `backend/test/connector-capabilities.test.mjs`, `backend/test/linux-inventory.test.mjs`, `backend/test/operations-lifecycle.test.mjs`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test` con `OPENSSL_BIN` configurado: 175 pruebas totales, 170 aprobadas, 0 fallidas y 5 omitidas.
- Bootstrap en `.130`: helper root `/usr/local/sbin/infraops-power-helper` y regla `/etc/sudoers.d/infraops-power` (`cparra ALL=(root) NOPASSWD: /usr/local/sbin/infraops-power-helper *`, `visudo` OK); backend desplegado en `496c585` (67 operaciones).
- Validado en vivo: `servers.linux_system_inventory` devuelve `bootTime=2026-12-29T20:41:58Z` y nombres reales de timers (corrección `33d9d01`); `servers.reboot_verification` con `since=2026-12-29T01:22:19.887Z` → `supported=true, rebooted=true, lastBootAt=2026-12-29T20:41:58Z`, y con `since=2026-12-30T01:22:00.000Z` → `rebooted=false`.
- `linux.power.schedule` `restart` 3600 s (`f460e365-b9c9-4e69-9d2b-725fbb30b684`, 2/2 aprobaciones): `succeeded`, `verified=true`, `idle → scheduled`, `scheduledFor=2026-12-30T02:24:06Z`; preflight duplicado rechazado (“Ya existe una acción de energía programada”).
- `linux.power.cancel` (`367b2b49-688b-4565-9464-48d4eb724c4e`, 1/1 aprobación): `succeeded`, `verified=true`, `scheduled → idle`; preflight posterior `before=idle`; `servers_health` confirma servidor operativo y 0 operaciones activas. No se reinició el servidor.

## Avance — 2026-12-29 — Fase 3 / Subplan 03: authorized_keys, plantillas sudoers e inventario Linux ampliado

### Objetivo

Cerrar el resto del bloque 3D con llaves SSH autorizadas y plantillas `sudoers` aprobadas, y cubrir la sección 2.1 con un inventario/diagnóstico Linux ampliado expuesto por MCP.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: tipos `LinuxAuthorizedKeyState`, `LinuxSudoersTemplateState`, `LinuxSystemInventory`; métodos en `LinuxAccessConnector` y `getLinuxSystemInventory` en `ServerInventoryConnector`.
- `backend/src/connectors/ssh-connector.ts`: `getLinuxAuthorizedKeyState`/`setLinuxAuthorizedKey` y `getLinuxSudoersTemplateState`/`setLinuxSudoersTemplate` mediante `/usr/local/sbin/infraops-access-helper`; `getLinuxSystemInventory`.
- `backend/src/connectors/linux-inventory.ts` (nuevo): comando compuesto de solo lectura y parser puro `parseLinuxSystemInventory`.
- `backend/src/connectors/winrm-connector.ts`: stub `getLinuxSystemInventory` con `supported:false`.
- `backend/src/operations/linux/access.ts`: `linux.ssh.authorized_key.add`, `linux.ssh.authorized_key.remove` y `linux.sudoers.template.set`.
- `backend/src/operations/catalog.ts`: catálogo ampliado de 62 a 65 operaciones.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: capability MCP `servers.linux_system_inventory` (`servers:inventory:read`).
- `backend/test/linux-inventory.test.mjs` (nuevo), `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs`, `backend/test/capabilities.test.mjs`, `backend/test/mcp-diagnostics.test.mjs`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`, `docs/planes/PLAN_SUB_03_LINUX_Y_SERVICIOS_SERVIDOR.md`, `docs/planes/PLAN_MAESTRO_COBERTURA_EMPRESARIAL.md`, `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test` con `OPENSSL_BIN` configurado: 173 pruebas totales, 168 aprobadas, 0 fallidas y 5 omitidas.
- Pruebas dirigidas (`operations.test.mjs`, `linux-inventory.test.mjs`, `capabilities.test.mjs`, `mcp-diagnostics.test.mjs`): 38 aprobadas, 0 fallidas.
- Validado en vivo en `.130` con `/usr/local/sbin/infraops-access-helper` y regla sudoers: `servers.linux_system_inventory` devolvió sistema/recursos/systemd/almacenamiento/red/seguridad/kernels/contenedores (Ubuntu 26.04, kernel 7.0.0-56, vmware, 2 vCPU, 31 sockets, ufw; corrección de nombres de timers en `33d9d01`); `linux.ssh.authorized_key.add`/`remove` sobre usuario temporal `ssh_demo` (`f0983746...`, `21488e6a...`, `absent → present → absent`, `verified=true`); `linux.sudoers.template.set` `service_status` sobre grupo temporal `sudo_demo` (`743da92f...`, `9c50aece...`, 2/2 aprobaciones, `absent → present → absent`, `verified=true`); usuario y grupo temporales eliminados (`a804f4f7...`, `d6205f9c...`, 2/2 aprobaciones). Sin operaciones activas al finalizar. La tool `servers.linux_system_inventory` requiere refrescar el catálogo del cliente OpenCode para aparecer en `tools`.

## Avance — 2026-12-29 — Fase 3 / Subplan 03: preparación automática de motores web por MCP

### Objetivo

Permitir que la IA prepare Apache/HAProxy/Caddy (puerto, sitio por defecto, validación y reinicio) sin que el usuario ejecute comandos manuales, mediante una operación MCP controlada y un helper root-owned.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: `prepareLinuxWebService` en `LinuxWebConnector`.
- `backend/src/connectors/ssh-connector.ts`: ejecuta `sudo -n /usr/local/sbin/infraops-web-engine prepare <motor> <puerto>` con timeout 120 s y verifica servicio activo/config OK.
- `backend/src/operations/linux/web.ts`: nueva operación `linux.web.service.prepare` (crítica, 2 aprobaciones, sin rollback; nginx solo puerto 80).
- `backend/src/operations/catalog.ts`: catálogo ampliado de 61 a 62 operaciones.
- `backend/src/services/web-deploy-planner.ts`: añade paso `prepare_engine` para Apache.
- `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs`, `backend/test/web-deploy-plan.test.mjs`: flujo HTTP de preparación, rechazo de nginx en puerto distinto y receta actualizada.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`, `docs/registros/CONTEXTO.md`.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test` con `OPENSSL_BIN` configurado: 170 pruebas totales, 165 aprobadas, 0 fallidas y 5 omitidas.
- Pruebas dirigidas: 36 aprobadas, 0 fallidas.
- Validado en vivo en `.130`: paquetes `apache2` (2.4.66), `haproxy` (3.2.25) y `caddy` (2.6.2) instalados vía `linux.package.install`; `linux.web.service.prepare` configuró Apache en 8080, HAProxy en 8083 y Caddy en 8084 (`succeeded`, `verified=true`, `configTestOk=true`, puertos accesibles por sondeo local). `linux.web.site.create`/`delete` de vhost Apache (`infraops-demo-apache`, 8080) con verificación y limpieza final; `linux.web.service.reload` de Apache y HAProxy correctos; Caddy reload falló inicialmente por `admin off` en el Caddyfile, se corrigió en `69ee587` con fallback a `restart` y el reintento (`5dd48678...`) quedó `succeeded`, `verified=true`. Corregido también el falso positivo `httpd` en Ubuntu (requiere binario `httpd`). Cierre posterior de servicios de prueba: `apache2`, `haproxy` y `caddy` detenidos y deshabilitados con `linux.systemd.unit.set_active`/`set_enabled` (`succeeded`, `verified=true`); puertos 8080/8083/8084 cerrados, nginx en 80 activo. Sin operaciones activas al finalizar.

## Avance — 2026-12-29 — Fase 3 / Subplan 03: creación automática de vhosts web (ampliación bloque 3E)

### Objetivo

Sustituir el paso manual de creación de vhosts de la receta de despliegue web por operaciones controladas para nginx y Apache (`linux.web.site.create` y `linux.web.site.delete`) con plantillas, validación, recarga y rollback; además de validar bloqueo/desbloqueo real de usuario (`lock_demo`).

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: `LinuxWebSiteCreateInput`, métodos `createLinuxWebSite`/`removeLinuxWebSite` en `LinuxWebConnector`.
- `backend/src/connectors/ssh-connector.ts`: creación/eliminación de vhosts mediante `/usr/local/sbin/infraops-web-site`, validación de configuración y recarga; verificación posterior de existencia/configuración.
- `backend/src/operations/linux/web-site-create.ts` (nuevo): `linux.web.site.create` (reversible, rollback elimina vhost) y `linux.web.site.delete` (crítica, sin rollback); `documentRoot` validado dentro de `fileRoots`.
- `backend/src/operations/catalog.ts`: catálogo ampliado de 59 a 61 operaciones.
- `backend/src/services/web-deploy-planner.ts`: la receta usa `linux.web.site.create` para nginx/Apache y mantiene paso manual solo para Caddy/HAProxy.
- `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs`, `backend/test/web-deploy-plan.test.mjs`: pruebas de creación/eliminación de vhost, comandos del helper, validaciones y receta actualizada.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`, `docs/registros/CONTEXTO.md`: alcance y helpers.
- Validación adicional registrada: `lock_demo` creada, contraseña manual, bloqueo (`debb38a7...`), desbloqueo (`d31720aa...`) y eliminación con home (`a635488e...`, 2/2 aprobaciones); `docs/registros/CONTEXTO.md` actualizado en `629f5e9`.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test` con `OPENSSL_BIN` configurado: 170 pruebas totales, 165 aprobadas, 0 fallidas y 5 omitidas.
- Pruebas dirigidas (`operations.test.mjs`, `web-deploy-plan.test.mjs`, `operations-lifecycle.test.mjs`): 35 aprobadas, 0 fallidas.
- Validado en vivo en `.130` con nginx 1.28.3 y helper `/usr/local/sbin/infraops-web-site`: `linux.web.site.create` (`infraops-demo`, puerto 8081, root `/var/www/html`, ticket `TEST-WEB-006`) → `succeeded`, `verified=true`, archivo generado con plantilla, `nginx -t` OK y puerto 8081 accesible por sondeo local; `linux.web.site.delete` (`TEST-WEB-007`) → crítica con 2/2 aprobaciones, `succeeded`, `verified=true`, sitio eliminado, puerto 8081 cerrado y `default` en 80 intacto. Apache/Caddy/HAProxy quedan cubiertos por unitarias y pendientes de host sin conflicto de puerto 80.

## Avance — 2026-12-29 — Corrección de arranque con Neon pooled y timeout SSH de paquetes

### Objetivo

Eliminar el fallo recurrente `P1002` al adquirir el advisory lock de Prisma contra PostgreSQL externo de Neon usando el endpoint pooled, y permitir operaciones de paquetes que tardan más de 15 s por SSH.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/runtime/embedded-postgres.ts`: `migrationDatabaseUrl` usa `DIRECT_DATABASE_URL`/`DIRECT_URL` o elimina `-pooler` del host Neon y el parámetro `pgbouncer` solo para migraciones; `runMigrations` es async, detecta `P1002`/advisory lock, termina sesiones que retienen el lock `72707369` con `pg` (`pg_terminate_backend`) y reintenta una vez.
- `backend/src/index.ts`: `await runMigrations(databaseUrl)`.
- `backend/src/connectors/ssh-connector.ts`: `runSsh` acepta `{ timeoutMs }`; operaciones de paquetes usan 240 s (instalar/desinstalar), 840 s (actualizaciones de seguridad) y 100 s (limpiar caché).
- `backend/test/migration-url.test.mjs` (nuevo): prueba del cambio de host pooled a directo en Neon y override directo.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `node --test backend/test/migration-url.test.mjs`: 1 aprobada.
- Validado en vivo en `.130`: el backend arrancó contra Neon usando el endpoint directo y aplicó migraciones (el lock pooled previo quedó resuelto); además permitió completar la instalación de `nginx` con timeout SSH de 240 s (`f0de7936...`, `succeeded`).

## Avance — 2026-12-29 — Fase 3 / Subplan 03: receta MCP de despliegue web (servicios web)

### Objetivo

Permitir que la IA reciba del MCP una receta estructurada para desplegar un sitio estático en nginx, Apache, Caddy o HAProxy: elegir el motor según el inventario, instalar el paquete si falta (allowlist), publicar contenido, habilitar o crear el vhost con plantilla, recargar con validación, revisar firewall y verificar.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (cambios locales sobre `761b84e`).
- `backend/src/services/web-deploy-planner.ts` (nuevo): `buildWebDeployPlan` puro con recomendación de motor y pasos estructurados (`tools`, `operationId`, `params`, `requiredApprovals`, `status`, `filePath`, `configSnippet`).
- `backend/src/validation/inputs.ts`: `webDeployPlanSchema`/`webDeployPlanFields`.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: capability MCP `servers.web_deploy_plan` (`servers:inventory:read`).
- `backend/src/operations/linux/packages.ts`: allowlist integrada ampliada con `nginx`, `apache2`, `caddy` y `haproxy`.
- `backend/test/web-deploy-plan.test.mjs` (nuevo), `backend/test/capabilities.test.mjs`, `backend/test/mcp-diagnostics.test.mjs`: recetas para motores instalados/sin instalar, configuración inválida, raíz no permitida y motores manuales.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`: documentación de la tool y alcance.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test` con `OPENSSL_BIN` configurado: 168 pruebas totales, 163 aprobadas, 0 fallidas y 5 omitidas.
- Pruebas dirigidas (`web-deploy-plan.test.mjs`, `capabilities.test.mjs`, `mcp-diagnostics.test.mjs`, `operations.test.mjs`): 39 aprobadas, 0 fallidas.
- Pendiente despliegue en `.130` y validación en vivo; la edición de archivos de vhost sigue siendo un paso manual guiado por plantilla (nginx/Apache/Caddy) y la publicación usa `servers.create_web_page` dentro de `fileRoots`.

## Avance — 2026-12-29 — Fase 3 / Subplan 03: servicios web y proxies Linux (bloque 3E)

### Objetivo

Añadir operaciones controladas para servicios web/proxies Linux: detectar nginx/Apache/HAProxy/Caddy, validar configuración antes de recargar/reiniciar con rollback, y habilitar/deshabilitar sitios nginx/Apache existentes con validación y reversión; exponer inventario de servicios y sitios.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (cambios locales sobre `d972188`, pendientes de commit).
- `backend/src/interfaces/server-connector.ts`: capability `linux.web`, tipos `LinuxWebServiceName`, `LinuxWebServiceState`, `LinuxWebSiteState`, `LinuxWebInventory`, interfaz `LinuxWebConnector`, método `getLinuxWebInventory` en `ServerInventoryConnector`.
- `backend/src/connectors/ssh-connector.ts`: implementación de detección/estado/prueba de configuración/recarga/sitios nginx y Apache y del inventario web; `getLinuxWebInventory` en `SshConnector`.
- `backend/src/connectors/winrm-connector.ts`: stub `getLinuxWebInventory` (`supported:false`).
- `backend/src/operations/linux/web.ts` (nuevo): `linux.web.service.reload` y `linux.web.site.set_enabled`.
- `backend/src/operations/catalog.ts`: catálogo ampliado de 57 a 59 operaciones.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts`: capability MCP `servers.linux_web_inventory` (`servers:inventory:read`).
- `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs`, `backend/test/connector-capabilities.test.mjs`, `backend/test/capabilities.test.mjs`, `backend/test/mcp-diagnostics.test.mjs`: flujos HTTP, rollback de recarga, validaciones, sitios nginx y comandos/parseo SSH.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`, `docs/planes/PLAN_SUB_03_LINUX_Y_SERVICIOS_SERVIDOR.md`, `docs/planes/PLAN_MAESTRO_COBERTURA_EMPRESARIAL.md`: alcance y estado.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test` con `OPENSSL_BIN` configurado: 163 pruebas totales, 158 aprobadas, 0 fallidas y 5 omitidas.
- Pruebas dirigidas (`operations.test.mjs`, `operations-lifecycle.test.mjs`, `connector-capabilities.test.mjs`, `capabilities.test.mjs`): 37 aprobadas, 0 fallidas.
- Validación en vivo en `.130` (Ubuntu 26.04, nginx 1.28.3 instalado con `linux.package.install` y helper `/usr/local/sbin/infraops-nginx-site`): `servers.linux_web_inventory` muestra nginx activo y `nginx -t` OK; `linux.web.service.reload` `nginx` (`d9a1c889...`, `succeeded`, `verified=true`, `configTestOk=true`); `linux.web.site.set_enabled` `default` `enabled → disabled` (`5e0e24e9...`, `succeeded`, `verified=true`, puerto 80 cerrado en sondeo local) y `disabled → enabled` (`93baf808...`, `succeeded`, `verified=true`, puerto 80 accesible); `servers.web_deploy_plan` y `servers.linux_ssh_config` validados por MCP; `operations_retry` de instalación de nginx (`f0de7936...`, `succeeded`, `verified=true`, `packageVersion=1.28.3-2ubuntu1.16`). La edición de vhosts/certificados y `php-fpm`/bases de datos quedan para ampliación posterior.

## Avance — 2026-12-29 — Fase 3 / Subplan 03: usuarios, grupos y acceso SSH Linux (bloque 3D)

### Objetivo

Cubrir de punta a punta la gestión controlada de usuarios y grupos locales Linux y el endurecimiento de OpenSSH: creación/eliminación/bloqueo/cambio de shell de usuarios, creación/eliminación y membresía de grupos no críticos, cambio de directivas SSH en allowlist con validación previa y rollback, y consulta de la configuración efectiva de OpenSSH.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (cambios locales pendientes de commit sobre `fdbda47`).
- `backend/src/interfaces/server-connector.ts`: capability `linux.access`, tipos `LinuxUserState`, `LinuxGroupState`, `LinuxSshDirectiveState`, `LinuxSshConfigInventory`, interfaz `LinuxAccessConnector`, método `getLinuxSshConfig` en `ServerInventoryConnector`.
- `backend/src/connectors/ssh-connector.ts`: implementación de `LinuxAccessConnector` con `getent`, `passwd -S/-l/-u`, `useradd`/`userdel`/`usermod`, `groupadd`/`groupdel`/`gpasswd`, `sshd -T/-t`, drop-in `/etc/ssh/sshd_config.d/99-infraops-<directiva>.conf` con base64 y recarga `systemctl reload ssh`/`sshd`; `getLinuxSshConfig` devuelve configuración efectiva y huellas de llaves de host.
- `backend/src/connectors/winrm-connector.ts`: stub `getLinuxSshConfig` con `supported:false`.
- `backend/src/operations/linux/access.ts` (nuevo): `linux.user.create`, `linux.user.delete`, `linux.user.set_locked`, `linux.user.set_shell`, `linux.group.create`, `linux.group.delete`, `linux.group.member.add`, `linux.group.member.remove` y `linux.ssh.directive.set`.
- `backend/src/operations/catalog.ts`: catálogo ampliado de 48 a 57 operaciones.
- `backend/src/services/infrastructure-service.ts` y `backend/src/capabilities/registry.ts`: capability MCP `servers.linux_ssh_config` (`servers:inventory:read`).
- `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs`, `backend/test/connector-capabilities.test.mjs`, `backend/test/capabilities.test.mjs`, `backend/test/mcp-diagnostics.test.mjs`: flujos HTTP, preflight, rollback, comandos/parseo SSH y registro de la nueva capability.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`, `docs/planes/PLAN_SUB_03_LINUX_Y_SERVICIOS_SERVIDOR.md`, `docs/planes/PLAN_MAESTRO_COBERTURA_EMPRESARIAL.md`: alcance, `sudoers` mínimo y estado.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test` con `OPENSSL_BIN` configurado: 162 pruebas totales, 157 aprobadas, 0 fallidas y 5 omitidas.
- Pruebas dirigidas de operaciones: 33 aprobadas, 0 fallidas.
- Protecciones implementadas: rechazo de `root`, cuentas/grupos del sistema (UID/GID < 1000) y cuenta del conector SSH; bloqueo de desactivar `PasswordAuthentication` si el conector usa contraseña, `PubkeyAuthentication` si usa llave y restricciones de root si el conector usa root; el drop-in SSH se valida con `sshd -t` antes de recargar y se revierte si falla la verificación.
- Validación en vivo en `.130` (Ubuntu 26.04, `sudo` sin comodines en rutas de argumentos): `linux.user.create` `prueba_demo` (`succeeded`, `verified`, `absent → present`), `linux.user.set_shell` a `/usr/sbin/nologin` (`succeeded`, `verified`), `linux.group.create` `grupo_prueba` (`succeeded`, `verified`), `linux.group.member.add`/`remove` (`succeeded`, `verified`, `not_member ↔ member`), `linux.ssh.directive.set` `maxauthtries` `6 → 3 → 6` (crítica con 2/2 aprobaciones por cambio, `sshd -t`/`sshd -T` verificados, drop-in `/etc/ssh/sshd_config.d/99-infraops-maxauthtries.conf`), `linux.user.delete` y `linux.group.delete` (críticas con 2/2 aprobaciones, `verified`; usuario y grupo temporales eliminados). Preflight rechazó `root`, grupo inexistente, `passwordauthentication: no` (conector usa contraseña) y `permitrootlogin: yes`; `set_locked` sobre la cuenta recién creada rechazó porque ya estaba bloqueada. Validación adicional de contraseña: cuenta `lock_demo` creada con `linux.user.create` (`0340cc28...`), contraseña asignada manualmente (`sudo passwd`), `linux.user.set_locked` bloquear (`debb38a7...`, `unlocked → locked`, `verified=true`), desbloquear (`d31720aa...`, `locked → unlocked`, `verified=true`) y eliminar con home (`a635488e...`, crítica 2/2 aprobaciones, `verified=true`); usuario ausente al finalizar. Sin operaciones activas al finalizar. La tool MCP `servers.linux_ssh_config` existe en el backend (capability registrada y probada localmente) pero el cliente OpenCode actual necesita reconectar para refrescar el catálogo de tools.
- Fuera de este bloque (ampliación posterior del mismo tema): gestión de `authorized_keys` y plantillas de `sudoers`.

## Avance — 2026-12-29 — Fase 3 / Subplan 03: paquetes y parches Linux (bloque 3C) y cierre de lectura de firewall

### Objetivo

Cerrar el tema de firewall Linux con la lectura de reglas privilegiada y documentar el `sudoers` mínimo, y completar el tema de paquetes y parches Linux con detección de gestor, allowlist, instalación/desinstalación, actualizaciones de seguridad, limpieza de caché y corrección del inventario de actualizaciones pendientes para `apt`, `dnf`, `yum` y `zypper`.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (cambios locales sobre `d121658`, pendientes de commit).
- `backend/src/interfaces/server-connector.ts`: capability `linux.package`, tipos `LinuxPackageManager`, `LinuxPackageState`, `LinuxSecurityUpdate`, `LinuxSecurityUpdatesState`, `LinuxPackageCacheState`, interfaz `LinuxPackageConnector`, campo opcional `repository` en `PackageUpdate`.
- `backend/src/config.ts`: `linuxPackageAllowlist` desde `LINUX_PACKAGE_ALLOWLIST`.
- `backend/src/operations/linux/packages.ts` (nuevo): `linux.package.install`, `linux.package.remove`, `linux.package.update_security` y `linux.package.clean_cache`.
- `backend/src/operations/catalog.ts`: catálogo ampliado de 44 a 48 operaciones.
- `backend/src/connectors/ssh-connector.ts`: implementación de `LinuxPackageConnector` con detección de `apt`/`dnf`/`yum`/`zypper`, comandos fijos y `sudo -n`; `listFirewallRules` ahora usa `sudo -n ufw status numbered`/`firewall-cmd --list-all`/`nft list ruleset`/`iptables -S`; `pendingUpdates` corregido para `apt`/`dnf`/`yum`/`zypper` con versión actual, disponible y repositorio.
- `backend/src/connectors/operations-parsers.ts`: `isValidLinuxPackageName`, `parseLinuxSecurityUpdates` y `parsePendingUpdates` con repositorio.
- `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs`, `backend/test/connector-capabilities.test.mjs`: flujo HTTP de instalación/eliminación/seguridad/caché, rollback de instalación, allowlist, preflight negativo, comandos SSH/parseo para `apt` y `zypper`, y lectura de reglas `ufw` con `sudo -n`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`, `docs/planes/PLAN_SUB_03_LINUX_Y_SERVICIOS_SERVIDOR.md`, `docs/planes/PLAN_MAESTRO_COBERTURA_EMPRESARIAL.md`: alcance y `sudoers` de los bloques 3B/3C.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test` con `OPENSSL_BIN` configurado: 161 pruebas totales, 156 aprobadas, 0 fallidas y 5 omitidas.
- Pruebas dirigidas de operaciones (`operations.test.mjs`, `operations-lifecycle.test.mjs`, `connector-capabilities.test.mjs`): 31 aprobadas, 0 fallidas.
- Decisión de seguridad: los repositorios de paquetes siguen siendo configuración administrada del servidor; las operaciones no crean ni modifican fuentes de repositorios y usan los repositorios ya configurados/verificados por el gestor.
- Validado en vivo en `.130` (Ubuntu 26.04, `apt`, `ufw`): `servers.list_firewall_rules` devuelve solo reglas reales (`22/tcp`, `3000/tcp`) sin cabeceras; `servers.pending_updates` devuelve versión actual, disponible y repositorio correctos (60 pendientes); `linux.package.install` de `tree` (solicitud `230bc8e9...`, `succeeded`, `verified=true`, `absent → installed`, `packageVersion=2.3.1-1`, `auditRef=operation:230bc8e9...`); `linux.package.remove` de `tree` (solicitud `c9e2ab4a...`, crítica con 2/2 aprobaciones, `succeeded`, `verified=true`, `installed → absent`, `auditRef=operation:c9e2ab4a...`); `linux.package.clean_cache` (solicitud `d5d514f8...`, `succeeded`, `verified=true`, `populated → empty`, `auditRef=operation:d5d514f8...`; antes se corrigió la verificación para contar solo `.deb`/`.rpm` porque `apt-get clean` deja `lock`). `linux.package.update_security` rechazó en preflight porque no hay actualizaciones de seguridad pendientes; `linux.package.install`/`remove` rechazaron paquetes fuera de allowlist y paquetes ausentes. El sudoers mínimo de `ufw`/`apt-get` quedó validado con `visudo -c` y `sudo -n`. `dnf`/`yum`/`zypper` y `firewalld` quedan cubiertos por unitarias y pendientes de laboratorio multi-distro. Sin operaciones activas al finalizar; sin secretos registrados.

## Avance — 2026-12-29 — Fase 3 / Subplan 03: firewall Linux con ufw/firewalld (bloque 3B)

### Objetivo

Ampliar las operaciones controladas de Linux con la gestión de puertos entrantes en `ufw` y `firewalld`, exigiendo firewall activo, validando la salvaguarda del puerto SSH, verificando el estado posterior y revirtiendo automáticamente si falla.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (cambios locales sobre `d681e69`, sin commits nuevos).
- `backend/src/interfaces/server-connector.ts`: capability `linux.firewall`, tipos `LinuxFirewallBackend`, `LinuxFirewallPortRule`, `LinuxFirewallPortState` e interfaz `LinuxFirewallConnector` en `ConnectorCapabilityMap`.
- `backend/src/connectors/ssh-connector.ts`: `SshConnector` declara `linux.firewall` e implementa `getLinuxFirewallPortState`/`setLinuxFirewallPortState` con detección del backend activo, comandos fijos, validación de puerto/protocolo y relectura del estado.
- `backend/src/connectors/operations-parsers.ts`: `parseUfwPortRuleState` y `parseFirewalldPortRuleState`.
- `backend/src/operations/linux/firewall.ts` (nuevo): operaciones `linux.firewall.port.allow` y `linux.firewall.port.remove` (`change_reversible`, aprobación de otra persona, dry-run, verificación y rollback; rechazan firewall inactivo, regla duplicada/inexistente y eliminación del puerto SSH `server.port` o 22).
- `backend/src/operations/catalog.ts`: catálogo ampliado de 42 a 44 operaciones.
- `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs`, `backend/test/connector-capabilities.test.mjs`: pruebas de catálogo, flujo HTTP de solicitud/aprobación/ejecución, preflight negativo, rollback y comandos/parseo SSH para `ufw` y `firewalld`.
- `docs/planes/PLAN_SUB_03_LINUX_Y_SERVICIOS_SERVIDOR.md`, `docs/planes/PLAN_MAESTRO_COBERTURA_EMPRESARIAL.md`, `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md`: estado y documentación del bloque 3B.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test` con `OPENSSL_BIN` configurado (Git Bash `openssl.exe`): 160 pruebas totales, 155 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`). Sin `OPENSSL_BIN` en el PATH, las 8 pruebas de `panel.test.mjs`/`protocols.test.mjs` que generan certificados fallan por `spawnSync openssl ENOENT`, igual que antes de este bloque.
- Pruebas dirigidas (`operations.test.mjs`, `operations-lifecycle.test.mjs`, `connector-capabilities.test.mjs`, `operations-engine.test.mjs`): 37/37 aprobadas.
- Sin secretos registrados. Validación en vivo en el servidor `infraops` (Ubuntu 26.04, `ufw` activo): `linux.firewall.port.allow` con `18080/tcp` (solicitud `0e60f3cf...`, aprobación de otra cuenta, `succeeded`, `verified=true`, `absent → present`, `auditRef=operation:0e60f3cf...`) y `linux.firewall.port.remove` (solicitud `a3981f84...`, `succeeded`, `verified=true`, `present → absent`, `auditRef=operation:a3981f84...`). El preflight rechazó puerto inválido, regla duplicada, regla inexistente y eliminación del puerto SSH 22; sin operaciones activas al finalizar. El rollback automático queda cubierto por pruebas unitarias (no se forzó un fallo real).

## Avance — 2026-12-29 — Fase 2 / Subplan 02: preflight de restore point para Windows Server y prueba de firewall

### Objetivo

Corregir el preflight de `windows.restore_point.create` para detectar soporte real de System Restore y continuar las pruebas reales reversibles con una regla de firewall temporal.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (HEAD local `d681e69` + cambios sin commit).
- `backend/src/connectors/winrm-scripts/windows.ts`: el modo `windowsRestorePointState`/`createWindowsRestorePoint` ahora exige `Win32_OperatingSystem.ProductType = 1` (Windows cliente) además de existir `Checkpoint-Computer`; en Windows Server devuelve `supported=false` y el preflight rechaza antes de pedir aprobaciones.
- `docs/guias/GUIA_MCP_OPERACIONES.md` y `docs/reglas/REGLAS_DESARROLLO.md`: documentado el requisito de Windows cliente.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: correcto.
- Pruebas dirigidas (`windows-coverage`, `operations`, `operations-lifecycle`, `capabilities`): 33 aprobadas, 0 fallidas.
- Pendiente de desplegar y reiniciar el backend en la VM para revalidar por MCP que `windows.restore_point.create` se rechaza en preflight en el servidor Windows Server.
- Prueba de firewall reversible: la solicitud `17f660a7-b223-4174-9f3c-348672ed54e4` (`windows.firewall.rule.create`, regla `InfraOps-MCP-Test-20261229` inbound/allow tcp 59999 perfil any) fue aprobada y terminó `succeeded` (`absent → present`, `verified=true`, `auditRef=operation:17f660a7-b223-4174-9f3c-348672ed54e4`); `servers.windows_firewall_policy` confirma la regla habilitada (282 reglas) mientras `servers.list_firewall_rules` devuelve solo las primeras 100 y no la incluyó. Se creó y aprobó la solicitud de eliminación `1164ad4e-c41a-45de-a1d9-ea9023a2921b` (`windows.firewall.rule.delete`): `succeeded`, `present → absent`, `verified=true`, `auditRef=operation:1164ad4e-c41a-45de-a1d9-ea9023a2921b`; la política de firewall bajó a 281 reglas y la regla ya no aparece; sin operaciones activas.
- Durante el incidente de timeout de MCP se verificó que `/healthz` respondía 200 y `/readyz` se colgaba; luego `/readyz` volvió a responder 200 desde la VM y desde el PC sin tocar la configuración global (`installed=true`, `native`, `publicUrl=https://192.168.243.128:3000`, `database.mode=embedded`, 37 GB libres). El backend de la VM (`C:\Program Files\InfraOps\backend`) aún no tiene desplegada la corrección local del preflight: `operations.preview` de `windows.restore_point.create` sigue devolviendo plan en vez de rechazarlo.

## Avance — 2026-12-29 — Fase 2 / Subplan 02: prueba real de punto de restauración Windows (sección 5)

### Objetivo

Validar en vivo `windows.restore_point.create` en el servidor `infraops` tras aprobación múltiple real.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- Sin cambios de código en esta ronda; solo este registro en `docs/registros/CONTEXTO.md`.

### Resultado y validación

- Solicitud `8d1d77e4-f03a-43fe-9f1b-738d0b267744` (ticket `TEST-RESTORE-001`): 2/2 aprobaciones de cuentas distintas, 1 intento, terminó `failed` con `lastError="No se pudo completar la operación (rollback: not_supported)"`.
- Resultado estructurado del fallo: `status=failed`, `changes={before:"absent", requested:"present", observed:null}`, `rollback=not_supported`, `auditRef=operation:8d1d77e4-f03a-43fe-9f1b-738d0b267744`, `truncated=false` y `errorDetail` saneado con “Este sistema operativo no admite esta funcionalidad.”
- Causa: la preflight (`windowsRestorePointState`) solo comprueba que exista el cmdlet `Checkpoint-Computer`; en Windows Server 2022 el cmdlet existe pero `Checkpoint-Computer` no es compatible con el SKU/servidor y falla al ejecutar. `servers.windows_vss` reporta `vssAvailable=true` sin shadow copies ni storage.
- Hallazgo a corregir: detectar soporte real de System Restore en el preflight (p. ej. SKU servidor o prueba de disponibilidad) para rechazar antes de pedir aprobaciones; valorar si la operación debe quedar disponible solo en Windows cliente o documentar limitación en la guía.

## Avance — 2026-12-28 — Arquitectura: módulos profundos, seams y ciclo de vida de la página web

### Objetivo

Resolver los hallazgos de la revisión de arquitectura (`architecture-review`): concentrar la publicación web, las rutas remotas, los cambios de archivos, el motor de operaciones, el script WinRM y las coerciones en módulos profundos con interfaces estables; eliminar sondeos `typeof`, validaciones duplicadas y fakes que reimplementan transiciones; y dejar documentado cómo se gestiona el ciclo de vida de una página web.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- **Publicación web y rutas:** `backend/src/services/web-publishing.ts` (nuevo: `listRoots`, `listIisTargets`, `publishPath`, `publishIis`), `backend/src/services/remote-paths.ts` (nuevo: allowlist y resolución de rutas, HTML completo), `backend/src/services/infrastructure-service.ts` (delegación), `contracts/src/index.ts` (`WebRootsInfo`, `IisPublishTargetsInfo`, `WebPageResult`, `buildWebPageDestination`, `parseFileRoots`), `frontend/src/organisms/WebPagePublisher.tsx` (usa contratos compartidos y `usePanelResource`), `frontend/src/validation.ts` (delega en `parseFileRoots`).
- **Cambios de archivos:** `backend/src/services/file-changes.ts` (nuevo: `FileChanges`, definiciones por operación, `request`/`decide`/`list`), `backend/src/services/infrastructure-service.ts` (delegación).
- **Operaciones:** `backend/src/operations/engine.ts` (nuevo `OperationEngine`), `backend/src/operations/operation-ledger.ts` (nuevo port `OperationLedger` + `RepositoryOperationLedger`), `backend/src/operations/windows/firewall.ts` (`requestedValue` sin rama por id en el engine), `backend/src/app.ts` (`createApp` acepta `operationLedger`), `backend/test/helpers/operation-ledger.mjs` (adapter en memoria compartido por tests).
- **WinRM:** `backend/src/connectors/winrm-script.ts` + `backend/src/connectors/winrm-scripts/*.ts` (fragmentos por dominio: core, files, firewall, tasks, iis, windows), `backend/src/connectors/result-coercion.ts` (coerciones compartidas), `backend/src/connectors/winrm-connector.ts` (`winRmModes` como contrato, script compuesto).
- **Capabilities y conectores:** `backend/src/capabilities/contract.ts` (`invoke` valida permiso declarado y schema), `backend/src/services/authorization-service.ts` (`can` tolera usuario de prueba sin overrides), `backend/src/interfaces/server-connector.ts` (métodos no opcionales), `backend/src/connectors/ssh-connector.ts` (stubs `supported:false` para consultas Windows/IIS/eventos).
- **Frontend/contratos:** `contracts/src/index.ts` (`OperationPreview`), `frontend/src/organisms/ServerOperations.tsx` (tipo compartido), `frontend/src/operations.ts` (sin revalidar rangos/mínimos/máximos del backend), `frontend/test/operations.test.mjs` actualizado.
- **Pruebas nuevas/actualizadas:** `backend/test/web-publishing-module.test.mjs`, `backend/test/capabilities.test.mjs`, `backend/test/iis-publish.test.mjs`, `backend/test/windows-inventory.test.mjs`, `backend/test/operations-engine.test.mjs`, `backend/test/operations.test.mjs`.
- **Documentación:** `docs/reglas/REGLAS_DESARROLLO.md` (módulos, seams y ciclo de vida), `docs/guias/GUIA_MCP_OPERACIONES.md` (flujo operativo), este registro.

### Ciclo de vida de una página web (cómo debe manejarse)

1. **Descubrir destinos:** consultar `servers.web_roots` (`GET /api/servers/:id/web-roots`) para las `fileRoots` efectivas y, en Windows con IIS, `servers.iis_publish_targets` (`GET /api/servers/:id/iis-publish-targets`) para sitios, aplicaciones y directorios virtuales con `physicalPath` dentro de `fileRoots`.
2. **Elegir y calcular:** seleccionar raíz o destino IIS, subcarpeta opcional y `fileName` `.html`/`.htm`; `buildWebPageDestination` (`@infraops/contracts`) calcula `directory`/`path` con el separador del SO y detecta subcarpetas `.`/`..`. El panel usa esa función y el backend la misma, sin duplicar reglas.
3. **Validar en backend:** Zod + `resolveAllowedRemotePath`; documento HTML completo (`doctype`, `<html>`, `</html>`), máximo 32000 caracteres, sin rutas relativas/`..`/salida de `fileRoots`; en IIS el `physicalPath` debe quedar dentro de `fileRoots`. La validación de rangos del catálogo de operaciones también es solo backend.
4. **Publicar:** `WebPublishing` crea la carpeta si falta (idempotente) y escribe UTF-8 por SSH/WinRM con `writeTextFile`; `overwrite` define si reemplaza. No ejecuta shell ni comandos. En IIS no inicia el sitio ni recarga servicios; devuelve `siteState`/`applicationPool` para que el operador actúe.
5. **Verificar y servir:** la respuesta incluye `path`, `bytesWritten`, `root`/`directory` y metadatos IIS; servir requiere IIS instalado con el sitio iniciado y la ruta física correcta (o servidor web Linux configurado sobre la raíz). La comprobación de contenido/HTTP es una consulta posterior (`servers.read_text`, probe HTTP), no parte de la escritura.
6. **Actualizar o retirar:** se reutiliza el mismo flujo; no hay rollback automático de una página publicada. Para restaurar/retirar se sobrescribe con el contenido anterior o se usan las operaciones de archivos aprobadas (`FileChanges`).
7. **Auditar:** permisos `servers:write` (publicar), `servers:files:read` (raíces) y `servers:inventory:read` (destinos IIS); eventos `files.web_page`, `files.web_page_iis`, `iis.publish_target` y `server.files.*` sin guardar HTML, rutas sensibles ni credenciales.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 159 pruebas totales, 154 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Script PowerShell compuesto por fragmentos revalidado con `System.Management.Automation.Language.Parser` (0 errores); el test de contrato comprueba que los 118 modos de `winRmModes` aparecen en los fragmentos.
- Sin secretos registrados.
- Pendiente de desplegar y validar en vivo si se requiere; no se ejecutaron mutaciones reales.

## Avance — 2026-12-28 — Fase 2 / Subplan 02: expansión de variables de entorno en rutas físicas IIS

### Objetivo

Corregir el hallazgo de la validación real: `servers.iis_inventory` devolvía `physicalPath="%SystemDrive%\inetpub\wwwroot"` sin expandir, por lo que `servers.iis_publish_targets` excluía `Default Web Site` y `servers.create_iis_web_page` no podía publicar directo en el sitio.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/connectors/winrm-connector.ts`: el modo `iisInventory` expande variables de entorno con `[Environment]::ExpandEnvironmentVariables(...)` en `physicalPath` de sitios, aplicaciones y directorios virtuales, y en `logDirectory` de sitios.
- `backend/test/iis-publish.test.mjs`: prueba de regresión que verifica la expansión en la plantilla WinRM del inventario IIS.
- `docs/registros/CONTEXTO.md`: se conserva el registro de la validación IIS real en vivo del usuario.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 156 pruebas totales, 151 aprobadas, 0 fallidas y 5 omitidas.
- Plantilla PowerShell de WinRM validada con `System.Management.Automation.Language.Parser` (0 errores).
- Pendiente de desplegar en el servidor y confirmar en vivo que `servers.iis_publish_targets` incluye `Default Web Site` con `C:\inetpub\wwwroot` y que `servers.create_iis_web_page` publica en el sitio.

## Avance — 2026-12-28 — Fase 2 / Subplan 02: validación IIS real y publicación de página web (sección 5)

### Objetivo

Validar contra IIS real instalado en la VM las herramientas de inventario/operaciones IIS y la publicación de una página web por MCP.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (HEAD local `c2612c7`).
- Sin cambios de código en esta ronda; solo este registro en `docs/registros/CONTEXTO.md`.
- Página publicada en el servidor `infraops`: `C:\inetpub\wwwroot\arcade\index.html` (20255 bytes UTF-8).

### Resultado y validación

- IIS instalado en la VM (`Web-Server`, `Web-Mgmt-Tools`, `Web-Scripting-Tools`); `servers.iis_inventory` devuelve `Default Web Site` (`started`, `DefaultAppPool` `started`, binding `*:80:`, logDirectory correcto).
- Operaciones reales aprobadas y verificadas: detener y restaurar `Default Web Site` (`1f8ae2e1…`, `4393aaaf…`), agregar binding `*:8080:` (`c04e9d7a…`), reciclar `DefaultAppPool` (`514f398a…`, 2/2 aprobadores) y quitar el binding `*:8080:` (`5c3eefb8-e245-4ab3-b5a5-312086e4db4e`) con `succeeded`, resultado estructurado y `auditRef`. Inventario final: solo binding `*:80:`, sitio y pool `started`, sin operaciones activas; la página `http://win-pkpo53sgk9f/arcade/` sigue publicada.
- Publicación web: `servers.create_web_page` escribió `C:\inetpub\wwwroot\arcade\index.html`; `servers.read_text` confirma documento completo (20206 caracteres), `truncated=false`, y `Invoke-WebRequest http://win-pkpo53sgk9f/arcade/` respondió HTTP 200 con la página.
- Hallazgo: `servers.iis_publish_targets` excluye `Default Web Site` porque el inventario devuelve `physicalPath="%SystemDrive%\inetpub\wwwroot"` sin expandir la variable de entorno; se publicó usando `servers.create_web_page` con ruta física `C:\inetpub\wwwroot\arcade`. Conviene expandir variables de entorno en el inventario IIS para que `servers.create_iis_web_page` funcione directo sobre el sitio.
- Permisos: el token MCP actual obtuvo `servers:write` tras el ajuste; `servers.write_text_file` (que exige `servers:files:write`) sigue sin permiso.

## Avance — 2026-12-28 — Fase 2 / Subplan 02: publicación de páginas web en sitios, aplicaciones y directorios virtuales IIS (bloque 2AZ)

### Objetivo

Ampliar la publicación web en Windows para cubrir las formas conocidas de IIS —sitio raíz, aplicación y directorio virtual— además de la publicación por carpeta permitida, validando siempre que el `physicalPath` del destino esté dentro de `fileRoots`.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: `IisVirtualDirectoryInfo` y `virtualDirectories` en `IisInventory`.
- `backend/src/connectors/winrm-connector.ts`: `iisInventory` consulta `Get-WebVirtualDirectory` por sitio (máximo 100 por sitio, 200 en total) y normaliza `siteName`, `path`, `physicalPath` y `applicationPool`.
- `backend/src/validation/inputs.ts`: `iisSiteNameSchema`, `iisTargetPathSchema`, `webPageSubfolderSchema` (sin `.`, `..` ni caracteres de control) e `iisWebPageCreateFields`/`iisWebPageCreateSchema`.
- `backend/src/services/infrastructure-service.ts`: `listIisPublishTargets` devuelve destinos IIS (`site`, `application`, `virtual_directory`) cuyo `physicalPath` está dentro de `fileRoots`, con estado del sitio y pool, y `excluded` con el motivo; `createIisWebPage` valida HTML completo, resuelve sitio/aplicación/directorio virtual, rechaza destinos fuera de las rutas permitidas, crea la subcarpeta con `createFolder` y escribe con `writeTextFile` audando `files.web_page_iis`, `iis.publish_target` e `iis.publish_targets`.
- `backend/src/capabilities/registry.ts`: nuevas herramientas MCP `servers.iis_publish_targets` (`servers:inventory:read`) y `servers.create_iis_web_page` (`servers:write`).
- `backend/src/controllers/settings-controller.ts`: `GET /api/servers/:serverId/iis-publish-targets` y `POST /api/servers/:serverId/iis-web-pages`.
- Frontend: `frontend/src/organisms/WebPagePublisher.tsx` añade modo **Sitio / aplicación / directorio virtual IIS** cuando el servidor Windows expone IIS, con selector de destino, aviso si el sitio no está iniciado, estado de destinos excluidos y vista previa de la ruta física destino; conserva el modo **Carpeta permitida**.
- Pruebas: `backend/test/iis-publish.test.mjs` (destinos permitidos/excluidos, publicación en sitio/aplicación/directorio virtual, permisos, validaciones, auditoría sin contenido y normalización WinRM de directorios virtuales), `backend/test/capabilities.test.mjs` y `frontend/test/ui-standards.test.mjs`.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 155 pruebas totales, 150 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Plantilla PowerShell de WinRM revalidada con `System.Management.Automation.Language.Parser` (0 errores).
- Sin secretos registrados.
- Pendiente de validar en vivo en un Windows con IIS instalado: listar destinos, publicar en sitio/aplicación/directorio virtual y confirmar que el sitio sirve la página; no se ejecutaron mutaciones reales.

## Avance — 2026-12-28 — Fase 2 / Subplan 02: publicación de páginas web en rutas permitidas (bloque 2AY)

### Objetivo

Permitir que el modelo o el usuario publique una página web HTML en Windows o Linux eligiendo la carpeta destino dentro de las rutas permitidas (`fileRoots`) del servidor, eliminando la dependencia de la ruta fija `/var/www/infraops-demo` y cubriendo Windows/WinRM.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/validation/inputs.ts`: `webPageFileNameSchema` (solo `.html`/`.htm` seguro sin rutas), `webPageHtmlSchema` (documento obligatorio, máximo 32000 caracteres, sin nulos) y `webPageCreateSchema` (`directory`, `fileName` con default `index.html`, `html`, `overwrite`).
- `backend/src/services/infrastructure-service.ts`: `listWebRoots` devuelve raíces efectivas, configuradas, predeterminadas y separador del SO; `createWebPage` valida que el documento HTML sea completo, resuelve la carpeta y el archivo contra `fileRoots` (rechaza `..`, rutas relativas y fuera de raíz), crea la carpeta destino dentro de la raíz si no existe y escribe el HTML por la capability `files` (SSH o WinRM), con auditoría `server.files.operation` (`files.web_page`) sin guardar contenido.
- `backend/src/capabilities/registry.ts`: nuevas herramientas MCP `servers.web_roots` (`servers:files:read`) y `servers.create_web_page` (`servers:write`); `servers.deploy` y `servers.write_file` ahora reciben `directory`/`fileName` y usan la publicación cross-platform en vez de la ruta fija Linux; descripciones y límites actualizados.
- `backend/src/controllers/settings-controller.ts`: `GET /api/servers/:serverId/web-roots` y `POST /api/servers/:serverId/web-pages`.
- `backend/src/connectors/winrm-connector.ts`: `createFolder` es idempotente si la carpeta ya existe y rechaza si la ruta existente no es una carpeta.
- Frontend: `frontend/src/organisms/WebPagePublisher.tsx` (nuevo) integrado en `ServerDetailsPage`: selector de carpeta permitida, subcarpeta, nombre de archivo, texto HTML, sobrescritura y ruta destino calculada; botón **Publicar página web**.
- Pruebas: `backend/test/mcp-files-inventory.test.mjs` (rutas permitidas y publicación Linux/Windows, rechazo fuera de raíz/nombre inválido/HTML incompleto, auditoría sin contenido) y `frontend/test/ui-standards.test.mjs`; `backend/test/capabilities.test.mjs` actualizado.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 152 pruebas totales, 147 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Plantilla PowerShell de WinRM revalidada con `System.Management.Automation.Language.Parser` (0 errores).
- Sin secretos registrados.
- Pendiente de validar en vivo tras desplegar: publicación de una página en una subcarpeta nueva en Windows y Linux desde MCP y desde el panel; no se ejecutaron mutaciones reales.

## Avance — 2026-12-28 — Fase 2 / Subplan 02: decodificación OEM de `netsh` en script proxy

### Objetivo

Corregir el mojibake persistente de `windows.network.proxy` tras `a87d4d1`: en cultura en-US `CurrentCulture.TextInfo.OEMCodePage` devolvió 437 mientras `netsh` emitía OEM 850.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/approved-powershell.ts`: el script `windows.network.proxy` lee `OEMCP` de `HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage` (con respaldo en `InstalledUICulture` y 437), crea `System.Diagnostics.ProcessStartInfo` para `%SystemRoot%\System32\netsh.exe winhttp show proxy` y decodifica stdout/stderr con `StandardOutputEncoding`/`StandardErrorEncoding` OEM, igual que `time_sync` con `w32tm.exe`; ya no depende de `[Console]::OutputEncoding` global.
- `backend/test/windows-coverage.test.mjs`: verifica que el script use `Nls\CodePage` y `StandardOutputEncoding`.
- Scripts PowerShell revalidados con `System.Management.Automation.Language.Parser` (0 errores).

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 150 pruebas totales, 145 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Pendiente de desplegar y revalidar en vivo la salida de `windows.network.proxy`; sin secretos registrados.

## Avance — 2026-12-28 — Fase 2 / Subplan 02: ajustes tras validación MCP del bloque 2AX

### Objetivo

Corregir las dos observaciones registradas en la validación en vivo del bloque 2AX: mojibake al capturar la salida de `netsh` en `windows.network.proxy` y `topProcesses` marcado como requerido en el JSON Schema pese a tener default 5.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (HEAD `baa846e` + este ajuste).
- `backend/src/approved-powershell.ts`: el script `windows.network.proxy` cambia temporalmente `[Console]::OutputEncoding` a la página OEM del sistema antes de invocar `netsh.exe winhttp show proxy` y restaura la codificación UTF-8 previa; `approvedPowerShellScriptMetadata` usa `z.toJSONSchema(..., { io: "input" })` para que `topProcesses` quede opcional con `default: 5` en el esquema.
- `backend/test/windows-coverage.test.mjs`: verifica que `topProcesses` no figure en `required` y conserve `default: 5`.
- Scripts PowerShell revalidados con `System.Management.Automation.Language.Parser` (0 errores).

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 150 pruebas totales, 145 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Pendiente de desplegar y revalidar en vivo la salida de `windows.network.proxy` y el metadato de `windows.performance.snapshot`. Sin secretos registrados.

## Avance — 2026-12-28 — Fase 2 / Subplan 02: validación MCP en vivo de las secciones 3 y 4 (bloque 2AX)

### Objetivo

Validar por MCP el despliegue de `baa846e` (scripts PowerShell aprobados, operaciones críticas nuevas, vista previa/dry-run e historial por servidor).

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (HEAD local `baa846e`).
- Sin cambios de código en esta ronda; solo este registro en `docs/registros/CONTEXTO.md`.
- Pruebas unitarias dirigidas: `windows-coverage.test.mjs`, `operations.test.mjs`, `capabilities.test.mjs`, `operations-engine.test.mjs` y `connector-capabilities.test.mjs`.

### Resultado y validación

- Catálogo MCP en vivo tras reconectar: 42 operaciones y herramientas nuevas `servers.catalog_scripts`, `servers.run_catalog_script` y `operations.preview` disponibles; integridad `494ec2a58a5c938c3f797cf366dddf5ee1876eec13cddf65ac66df1a20bf730e`, `pinned=false`, `matchesPinned=null`.
- `windows.volume.create` y `windows.restore_point.create` presentes como `change_critical`, `requiredApprovals=2`, `maxOutputBytes=16384`, `idempotent=true`, `allowed=true`, con 5 advertencias y ejemplo válido cada una; parámetros y esquemas expuestos.
- `servers.catalog_scripts`: 3 scripts versionados y firmados (`windows.service.dependencies`, `windows.network.proxy`, `windows.performance.snapshot`), hashes/firmas e integridad `a2e07824ddf6d185e7a4067dcddce77bee9f7a4dabad87c4f6e615af210bdbfe`; coincide con el build local.
- `servers.run_catalog_script`: ejecutó los 3 scripts correctamente (`Spooler`: `Running`, `Auto`, requeridos `RPCSS`/`http`; proxy WinHTTP directo, WinINet deshabilitado; snapshot de rendimiento con procesos top y default `topProcesses=5` al omitirlo); `truncated=false`. Casos negativos rechazados: script inexistente, parámetro extra (`command`), inyección en `serviceName`, parámetro requerido faltante, `topProcesses=50` fuera de rango; servicio inexistente devolvió error genérico saneado.
- `operations.preview`: dry-run de `windows.service.control` (Spooler) y `windows.rdp.set_enabled` (crítica, `requiredApprovals=2`), `windows.restore_point.create` (`before=absent`, `requested=present`, sin rollback) y `windows.volume.create` con disco inexistente rechazado; parámetros inválidos, operación inexistente y `breakGlass` no Root rechazados; `operations.list` antes/después idéntico (0 solicitudes creadas).
- Observaciones: la salida de `windows.network.proxy` muestra texto de `netsh` con mojibake (“Configuraci¢n”); el JSON Schema de `windows.performance.snapshot` marca `topProcesses` como requerido aunque el script aplica default 5 al omitirlo. Tras desplegar `a87d4d1`, revalidación MCP: schema de performance corregido (sin `required`; default `topProcesses=5` funciona), pero `windows.network.proxy` seguía con mojibake. Tras desplegar `2cd9fe9` (decodificación con OEMCP instalado), revalidación MCP final: integridad `a8a73650…878789`, hash de proxy `2936b6e0…5cca23`, salida `"Configuración actual del proxy WinHTTP:\r\n    Acceso directo (sin servidor proxy)."` sin mojibake; `truncated=false`. Prueba `windows-coverage.test.mjs` local: 4/4 aprobadas.
- Pruebas unitarias dirigidas: 39 aprobadas, 0 fallidas.
- No validado en vivo: panel de vista previa e historial por servidor; el token actual no tiene `audit:read`. `windows.volume.create` y `windows.restore_point.create` no se ejecutaron (solo preview).

## Avance — 2026-12-28 — Fase 2 / Subplan 02: secciones 3 y 4 en conjunto (bloque 2AX)

### Objetivo

Cubrir brechas funcionales de la sección 3 (PowerShell aprobado y firmado, proxy/rendimiento/dependencias de servicios, crear volumen y crear punto de restauración) y de la sección 4 (vista previa/dry-run antes de solicitar e historial de cambios por servidor con evidencia).

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/approved-powershell.ts` (nuevo): catálogo inmutable de 3 scripts PowerShell versionados y firmados con SHA-256 (`windows.service.dependencies`, `windows.network.proxy`, `windows.performance.snapshot`), parámetros Zod, timeout, salida máxima e integridad del catálogo. Solo scripts de lectura; no acepta comandos ni código del usuario.
- `backend/src/interfaces/server-connector.ts`, `backend/src/connectors/winrm-connector.ts`, `backend/src/services/connector-invocation.ts`: nuevas capabilities declaradas `windows.approved_powershell` y `windows.vss`; modo WinRM `approvedPowerShell` con verificación de firma antes de ejecutar, métodos de creación/estado de volumen (`windowsVolumeCreationState`/`createWindowsVolume`) y de punto de restauración (`windowsRestorePointState`/`createWindowsRestorePoint`). Plantilla PowerShell validada sintácticamente con `System.Management.Automation.Language.Parser` (0 errores).
- `backend/src/operations/windows/storage.ts`, `backend/src/operations/windows/vss.ts` (nuevo), `backend/src/operations/catalog.ts`: nuevas operaciones críticas `windows.volume.create` (partición + formato NTFS/ReFS, bloquea letras A/B/C, exige espacio libre y disco existente, sin rollback) y `windows.restore_point.create` (`Checkpoint-Computer`, requiere System Restore disponible, sin rollback automático). Catálogo ampliado a 42 operaciones.
- `backend/src/services/infrastructure-service.ts`, `backend/src/validation/inputs.ts`, `backend/src/capabilities/registry.ts`, `backend/src/controllers/operations-controller.ts`: `servers.catalog_scripts` y `servers.run_catalog_script` (total 73 capabilities), `operations.preview` MCP y `POST /api/operations/preview` (dry-run con permisos, alcance, ventana, conflictos, estado actual/solicitado, impacto, advertencias y aprobaciones requeridas sin crear la operación). `requestOperation` y `previewOperation` comparten `prepareOperation`.
- Frontend: `frontend/src/organisms/ServerOperations.tsx` añade botón **Vista previa** con panel de impacto/antes/solicitado/rollback/advertencias; `frontend/src/organisms/ServerHistory.tsx` (nuevo) y `frontend/src/pages/ServerDetailsPage.tsx` muestran **Historial de cambios** del servidor con estado, aprobaciones, parámetros/evidencia y resultados.
- Pruebas: `backend/test/windows-coverage.test.mjs` (nuevo) cubre catálogo firmado, ejecución autorizada, salida truncada, firma WinRM, volumen y restore point; `backend/test/operations.test.mjs` cubre vista previa REST sin creación de solicitud; `backend/test/capabilities.test.mjs`, `backend/test/connector-capabilities.test.mjs`, `backend/test/operations-lifecycle.test.mjs`, `frontend/test/ui-standards.test.mjs` actualizados.
- `docs/planes/PLAN_SUB_02_OPERACIONES_CONTROLADAS_WINDOWS.md`, `docs/guias/GUIA_MCP_OPERACIONES.md` y `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 150 pruebas totales, 145 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Sin secretos registrados.
- Pendiente de validar en vivo tras desplegar: ejecución de los scripts aprobados, vista previa en panel, historial por servidor, `windows.volume.create` (requiere disco con espacio libre) y `windows.restore_point.create` (requiere System Restore habilitado); no se ejecutaron mutaciones reales. El catálogo PowerShell aprobado se limita intencionalmente a scripts de lectura de diagnóstico.

## Avance — 2026-12-28 — Fase 2 / Subplan 02: validación MCP en vivo de los bloques 2AU–2AW

### Objetivo

Validar por MCP el despliegue de los cambios de los bloques 2AU–2AW: verificación de servicios con espera de estados transitorios, aviso de aprobación parcial y metadatos/resultado acotado de la sección 2.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (HEAD local `51be2e2`, incluye `ca65662`, `6dc4b42` y `51be2e2`).
- Sin cambios de código en esta ronda; solo este registro en `docs/registros/CONTEXTO.md`.
- Pruebas unitarias dirigidas: `backend/test/operations-engine.test.mjs`, `operations.test.mjs`, `operations-lifecycle.test.mjs`, `capabilities.test.mjs` y `frontend/test/operations.test.mjs`.

### Resultado y validación

- Catálogo MCP: 40 operaciones, todas con `maxOutputBytes=16384` e `idempotent` booleano; solo `windows.scheduled_task.run` y `windows.iis.app_pool.recycle` con `idempotent=false`.
- Integridad MCP: digest `83cb302d7966f12e260b018b9694b751003f5fe7bed62f8b9c7d7011a174eb47`, `pinned=false`, `matchesPinned=null`; coincide con el digest calculado por el build local (`backend/dist/operations/catalog.js`).
- Ejecución en vivo nueva (solicitud `162c5afb-3ffa-4acc-a89c-45681e6e9519`, `windows.service.control` restart de `Spooler`, ticket `TEST-MCP-007`, aprobación única): `status=succeeded`, `attempts=1/1`, `result` estructurado con `status=succeeded`, `summary`, `target=service:Spooler`, `changes={before:"running",requested:"running",observed:"running"}`, `verified=true`, `auditRef=operation:162c5afb-3ffa-4acc-a89c-45681e6e9519`, `truncated=false`; PID de Spooler `3932 → 5676` y estado `Running`. La verificación con espera de estados transitorios funcionó en esta ejecución.
- Pruebas unitarias dirigidas: 43 aprobadas, 0 fallidas.
- No validado en vivo: truncado real de una salida voluminosa (cubierto por prueba unitaria a 512 B), indicador visual de truncado en panel, presentación de parámetros/auditRef en panel y aviso visual de aprobación parcial en panel; el token MCP actual no tiene `audit:read`.

## Avance — 2026-12-28 — Fase 2 / Subplan 02: cierre de la sección 2 (resultado acotado, salida máxima, idempotencia y evidencia) (bloque 2AW)

### Objetivo

Completar los puntos pendientes del motor de operaciones de la sección 2 del Subplan 02: metadatos declarativos de salida máxima e idempotencia, resultado estructurado y acotado en bytes, vista de parámetros redactados y evidencia de auditoría en el panel.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/controlled-operation.ts`: constantes y normalización de `maxOutputBytes` (512 B a 256 KiB; 16 KiB por defecto) y `idempotent` (por defecto `true`; las operaciones con efecto lateral repetible `windows.scheduled_task.run` y `windows.iis.app_pool.recycle` declaran `false`).
- `backend/src/operations/result.ts` (nuevo): `serializeOperationResult` limita el JSON UTF-8 a `maxOutputBytes`; si se excede conserva estado, resumen, objetivo, cambios escalares, `verified`/`error`/`rollback` y `auditRef`, agrega `truncated: true` y `outputLimitBytes`, y descarta salidas voluminosas como listas de actualizaciones.
- `backend/src/operations/catalog-metadata.ts` y `contracts/src/index.ts`: `maxOutputBytes` e `idempotent` en el catálogo, `GET /api/operations/catalog` y el digest SHA-256 de integridad.
- `backend/src/services/infrastructure-service.ts`: el resultado de éxito y de fallo ahora es estructurado (`status`, `summary`, `changes`, `auditRef`, `truncated`, campos existentes por compatibilidad) y pasa por el serializador acotado; el fallo conserva `errorDetail` saneado.
- Frontend: `frontend/src/operations.ts` (`parseOperationParams`, `operationAuditRef`, aviso de resultado truncado), `frontend/src/organisms/ServerOperations.tsx` (muestra salida máxima e idempotencia) y `frontend/src/pages/OperationsHistoryPage.tsx` (detalle con parámetros redactados y referencia de evidencia `auditRef`).
- Pruebas: `backend/test/operations-engine.test.mjs` (metadatos y truncado a 512 B), `backend/test/operations.test.mjs` (resultado estructurado), `frontend/test/operations.test.mjs` y `frontend/test/ui-standards.test.mjs`.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 145 pruebas totales, 140 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Pendiente de desplegar y validar en vivo el conjunto de cambios de los bloques 2AU–2AW; no se ejecutaron mutaciones reales.
- Sin secretos registrados.

## Avance — 2026-12-28 — Fase 2 / Subplan 02: aviso de aprobación parcial en el panel (bloque 2AV)

### Objetivo

Mostrar en el panel un estado/alerta explícito cuando una operación crítica queda `pending` con aprobaciones parciales (por ejemplo 1/2), actualizar el mensaje tras aprobar y evitar que el panel diga que la operación se ejecutó cuando en realidad falta otra aprobación.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (incluye el arreglo de verificación de servicios del bloque 2AU en `ca65662`, pendiente de desplegar y revalidar en vivo).
- `frontend/src/operations.ts`: `operationApprovalProgress` calcula `partial`, `remaining` y la etiqueta `Aprobación parcial 1/2 · falta 1 aprobación` para operaciones `pending` con aprobaciones parciales.
- `frontend/src/hooks/useApprovals.ts`: la consulta GraphQL de operaciones ahora solicita `requiredApprovals`, `approvalCount` y `approverIds`; la mutación de aprobación devuelve esos campos y el toast diferencia aprobación parcial (indica cuántas faltan) de operación encolada/ejecutada.
- `frontend/src/pages/DashboardPages.tsx`: en **Aprobaciones** se muestra un badge y una alerta con el número de operaciones con aprobación parcial, un badge por fila con el progreso exacto y el detalle del plan indica cuántas aprobaciones faltan; `approverIds` ya llega desde GraphQL para ocultar el botón a quien ya aprobó.
- Pruebas: `frontend/test/operations.test.mjs` (helper de progreso parcial) y `frontend/test/ui-standards.test.mjs` (consulta GraphQL, aviso en panel y mensaje de falta de aprobación).
- `docs/guias/GUIA_MCP_OPERACIONES.md`.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 144 pruebas totales, 139 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Pendiente de validar visualmente en el panel desplegado tras actualizar el servidor; no se ejecutaron mutaciones reales.
- Sin secretos registrados.

## Avance — 2026-12-28 — Fase 2 / Subplan 02: verificación estable de servicios Windows y detalle de fallo saneado (bloque 2AU)

### Objetivo

Corregir el falso fallo de `windows.service.control` cuando la verificación inmediata tras `Restart-Service` lee un estado transitorio (`Start Pending`/`Stop Pending`), y dejar el detalle saneado del fallo en el resultado para diagnóstico sin exponer secretos.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/windows/services.ts`: `windows.service.control.readState` reintenta la lectura del estado hasta 24 veces cada 250 ms (máximo ~6 s) mientras el servicio esté en `start pending`, `stop pending`, `continue pending` o `pause pending`; solo considera estables `running`/`stopped` y mantiene las precondiciones (por ejemplo, no reiniciar un servicio detenido). El timeout de la operación sigue acotando el ciclo completo.
- `backend/src/services/infrastructure-service.ts`: los resultados fallidos de ejecución incluyen `errorDetail` saneado (controles eliminados, máximo 300 caracteres y valores de `secretParams` reemplazados por `[redacted]`) además de `error` y `auditRef`; el log del backend usa el mismo detalle saneado. Los fallos tempranos también incluyen `auditRef`.
- `frontend/src/operations.ts`: `interpretOperation` muestra `errorDetail` entre paréntesis cuando existe, manteniendo el texto genérico y el rollback.
- Pruebas: `backend/test/operations-lifecycle.test.mjs` (estado `Start Pending`/`Stop Pending` → `Running` con 3 lecturas), `backend/test/operations-timeout.test.mjs` (`errorDetail` y `auditRef` en fallo) y `frontend/test/operations.test.mjs` (presentación de `errorDetail`).
- `docs/guias/GUIA_MCP_OPERACIONES.md` y `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- Causa confirmada por código: la verificación posterior a `apply` llamaba a `readState`, que rechazaba cualquier estado distinto de `running`/`stopped`; durante el reinicio el WMI devolvió un estado pendiente y el fallo genérico ocultaba el mensaje. No fue posible leer el log del backend por MCP porque el archivo de la instalación vive en `C:\ProgramData\InfraOps`, fuera de las raíces de archivos permitidas (`C:\users`, `C:\usuarios`, `C:\apps`).
- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 143 pruebas totales, 138 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Pendiente de revalidar en vivo tras desplegar el commit: reintento de `windows.service.control` restart de Spooler con aprobación única; no se ejecutaron mutaciones durante el desarrollo.
- Sin secretos registrados.

## Avance — 2026-12-28 — Fase 2 / Subplan 02: pruebas MCP en vivo de la sección 1 (bloque 2AS)

### Objetivo

Validar por MCP contra el servidor `infraops` las capacidades de la sección 1 publicada en `7be874a`: metadatos del catálogo, integridad, runbooks, verificación de reinicio, solicitud/cancelación de operaciones, aprobación múltiple en el plan y bloqueo por recurso activo, sin aprobar ni ejecutar cambios reales.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (HEAD local `31bfd0e`, sección 1 en `7be874a`).
- Sin cambios de código en esta ronda; solo este registro en `docs/registros/CONTEXTO.md`.
- Pruebas unitarias dirigidas ejecutadas: `backend/test/operations-engine.test.mjs`, `backend/test/capabilities.test.mjs` y `backend/test/operations.test.mjs`.

### Resultado y validación

- Identidad del token MCP usada en las pruebas: cuenta `Camilo Parra`; `audit.search` respondió sin permiso (`audit:read`), por lo que la auditoría no se pudo consultar por MCP en esta ronda.
- `operations.catalog`: 40 operaciones; las 40 exponen `warnings`, `examples` y `requiredApprovals`; las 19 `change_critical` exigen `requiredApprovals=2`.
- `operations.catalog_integrity`: digest SHA-256 `2a114242…d6737`, `pinned=false`, `matchesPinned=null` (despliegue sin `OPERATION_CATALOG_DIGEST`).
- `runbooks.list`: 4 plantillas aprobadas/versionadas con pasos, advertencias e integridad SHA-256 `cb57590e…19f8`.
- `servers.reboot_verification` en `infraops`: `lastBootAt=2026-12-27T23:06:58Z`; sin `since` devuelve `rebooted=null`; con `since` anterior devuelve `true`; con fecha futura devuelve `false`; fecha inválida devuelve error de validación ISO 8601.
- `operations.request` con `windows.registry.set_value` crítica: rechaza parámetros fuera del esquema; crea solicitud `pending` con plan (`target`, `before`, `requested`, `impact`, `warnings`, `requiredApprovals=2`), `approvalCount=0`, `approverIds=[]`; segunda solicitud sobre el mismo recurso rechazada con “Ya existe una operación activa sobre el mismo recurso”; `operations.cancel` deja `cancelled`, segundo cancel rechazado; tras cancelar se pudo crear otra solicitud sobre el mismo recurso y también se canceló. No quedaron solicitudes `pending`/`queued`/`running`.
- Pruebas unitarias dirigidas: 30 aprobadas, 0 fallidas.
- Flujo completo en vivo con aprobación múltiple (solicitud `caafce88-47f6-458f-8120-b8e768232603`, `windows.rdp.set_enabled` con RDP ya deshabilitado, sin cambio real): tras la primera aprobación de un Admin quedó `pending` con `approvalCount=1`, `requiredApprovals=2` y `approverIds` con un aprobador; la segunda aprobación de otra cuenta Admin distinta pasó a cola y el worker ejecutó en 1 intento: `status=succeeded`, `approvalCount=2`, `approverIds` con dos IDs distintos, `result.auditRef=operation:caafce88-47f6-458f-8120-b8e768232603`, `verified=true`, `observed=false`, `finishedAt=2026-12-28T02:45:14.447Z`.
- Mejora de UX detectada durante la prueba: al registrar una aprobación parcial (1/2) el panel debe mostrar una alerta/estado temporal explícito de que faltan aprobaciones (pendiente por implementar).
- Flujo de aprobación única en vivo (solicitud `2d2772c0-0e4a-41d1-af2e-3edc8340f26f`, `windows.service.control` restart de `Spooler`, ticket `TEST-MCP-005`): aprobada por una cuenta Admin y ejecutada por el worker en 1 intento, pero terminó `failed` con `lastError="No se pudo completar la operación (rollback: succeeded)"`, `rollback=succeeded` y `auditRef=operation:2d2772c0-0e4a-41d1-af2e-3edc8340f26f`. El servicio Spooler sí se reinició: PID pasó de `2060` a `6424` y quedó `Running`. Posible causa: la verificación inmediata leyó un estado transitorio del servicio tras el reinicio; requiere revisar el log del backend (`Fallo al ejecutar operación (windows.service.control)`) y considerar reintento acotado de verificación. Validado en vivo que el resultado fallido también incluye `auditRef`.
- Repetición de la Prueba A (solicitud `86b79184-f328-4fdb-a3d5-d32a6414e9bf`, mismo `windows.service.control` restart de `Spooler`, ticket `TEST-MCP-006`): aprobada por una cuenta Admin y ejecutada en 1 intento con `status=succeeded`, `auditRef=operation:86b79184-f328-4fdb-a3d5-d32a6414e9bf`, `before/requested/observed=running`, `verified=true`, `finishedAt=2026-12-28T03:09:44.196Z`; el PID de Spooler pasó de `6424` a `3932`. Confirma que el fallo anterior fue intermitente (carrera en la verificación inmediata tras el reinicio) y refuerza la necesidad de reintento/espera acotada en la verificación de servicios.
- No cubierto en vivo: entrega de webhooks y `OPERATION_CATALOG_DIGEST` fijado (solo pruebas unitarias). La auditoría no se pudo consultar por MCP porque el token actual no tiene `audit:read`.

## Avance — 2026-12-28 — Fase 2 / Subplan 02: alta de usuarios locales desde Usuarios y roles (bloque 2AT)

### Objetivo

Permitir crear cuentas locales desde el panel para probar el flujo completo de solicitudes, aprobación múltiple, ejecución y auditoría sin depender de cuentas SSO o del seed.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/validation/inputs.ts`: `localUserCreateSchema` compartido (correo válido normalizado, nombre 2-80 visible sin controles, rol `root`/`admin`/`operator`/`reader`, contraseña 12-128 ASCII imprimible y alcance opcional de hasta 200 servidores UUID).
- `backend/src/interfaces/infrastructure-repository.ts` y `backend/src/models/prisma-infrastructure-repository.ts`: `createLocalUser` con proveedor `local`, hash bcrypt, `allowedServerIds`/`allServersAllowed`, detección de correo duplicado sin distinguir mayúsculas.
- `backend/src/services/authentication-service.ts`: `createLocalUser(actor, input)` exige `users:write` y sesión local habilitada, bloquea rol Root para actores no Root, impide que un admin con alcance acotado cree usuarios generales o fuera de su alcance, hashea con bcrypt (costo 12), audita `user.local.created` sin contraseña y devuelve el usuario sin hash.
- `backend/src/controllers/settings-controller.ts`: `POST /api/settings/users` con `requireAuth`, `requirePermission("users:write")` y rate limit; responde 201 con datos públicos del usuario.
- `frontend/src/hooks/useUserPolicies.ts` y `frontend/src/hooks/index.ts`: `createUser` envía el alta por REST, muestra toast y refresca la lista.
- `frontend/src/organisms/UserPolicyTable.tsx` y `frontend/src/organisms/index.ts`: `CreateLocalUserForm` con nombre, correo, rol, contraseña y confirmación, alcance de servidores y validaciones locales; enmascara la contraseña y no muestra secretos.
- `frontend/src/pages/DashboardPages.tsx` y `frontend/src/routes/panel.tsx`: botón **Agregar usuario local** en **Usuarios y roles** (visible con `users:write`), apertura/cierre del formulario y alta conectada al hook.
- Pruebas: `backend/test/settings-users.test.mjs` (nuevo) y `frontend/test/ui-standards.test.mjs`.
- `docs/guias/MANUAL_USUARIO.md` y `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 142 pruebas totales, 137 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Sin secretos registrados; las contraseñas nunca se devuelven en respuestas, auditoría ni logs.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: sección 1 del motor de operaciones (bloque 2AS)

### Objetivo

Cerrar la sección 1 del Subplan 02 (motor de operaciones controladas): metadatos de catálogo con ejemplos y advertencias por operación, firma/integridad SHA-256 del catálogo en despliegue, aprobación múltiple configurable para operaciones críticas, plantillas de runbook aprobadas y versionadas, vista previa de impacto/dry-run enriquecida, bloqueo por recurso, notificaciones webhook, verificación de retorno tras reinicio y referencia explícita de auditoría en el resultado.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/catalog-metadata.ts` (nuevo): `operationMetadata`, `operationRequiredApprovals` (críticas usan `CRITICAL_OPERATION_APPROVALS`, por defecto 2, rango 1-5; override explícito por operación), `operationWarnings` (aprobación, riesgo crítico, sin rollback, secretos y timeout largo), ejemplos por esquema y `computeOperationCatalogIntegrity` (SHA-256 canónico del catálogo).
- `backend/src/operations/controlled-operation.ts`: metadatos opcionales `warnings`, `examples` y `requiredApprovals` en `defineOperation`; `catalog.ts` calcula `operationCatalogIntegrity` y expone `verifyOperationCatalogIntegrity`; `start.ts` valida `OPERATION_CATALOG_DIGEST` al arrancar y registra el digest.
- `backend/src/operations/runbooks.ts` (nuevo): plantillas aprobadas/versionadas con pasos validados contra el catálogo y `runbookCatalogIntegrity`; `runbooks.list` en MCP y `GET /api/operations/runbooks`.
- `backend/src/operations/windows/*`, `backend/src/operations/linux.ts`: ejemplos explícitos para tareas programadas, usuarios locales, binding IIS, certificados y systemd; advertencias específicas en operaciones críticas.
- `backend/src/config.ts`, `backend/src/notifications.ts` (nuevo): `CRITICAL_OPERATION_APPROVALS`, `OPERATION_CATALOG_DIGEST` y `NOTIFICATION_WEBHOOK_URLS`; webhooks JSON best-effort (máx. 10, timeout 5 s) sin bloquear ni exponer secretos.
- `backend/prisma/schema.prisma` + migración `20261227080000_operation_multi_approval`: columnas `required_approvals` y `approver_ids UUID[]`; `prisma-infrastructure-repository.ts` registra aprobadores y solo encola al alcanzar el número requerido (transacción con bloqueo `FOR UPDATE`).
- `contracts/src/index.ts`, `backend/src/types/domain.ts`, `backend/src/graphql/schema.ts`: `requiredApprovals`, `approvalCount`, `approverIds`; catálogo con `warnings`, `examples` y `requiredApprovals`.
- `backend/src/services/infrastructure-service.ts`: plan enriquecido (`warnings`, `requiredApprovals`, `impact`), bloqueo por recurso activo (mismo `target` en `pending`/`queued`/`running`), auditoría `operation.approval.recorded`, notificaciones de ciclo de vida, `auditRef` en resultado y `verifyReboot`.
- `backend/src/capabilities/registry.ts`: `operations.catalog_integrity`, `runbooks.list` y `servers.reboot_verification` (total 70 capabilities).
- `backend/src/validation/inputs.ts`, `backend/src/controllers/operations-controller.ts`: esquema de verificación de reinicio, integridad en `GET /api/operations/catalog` y ruta de runbooks.
- Frontend: `frontend/src/operations.ts`, `frontend/src/organisms/ServerOperations.tsx`, `frontend/src/pages/DashboardPages.tsx`, `frontend/src/pages/OperationsHistoryPage.tsx`: advertencias/ejemplos/aprobaciones requeridas en la solicitud, plan de impacto y progreso de aprobaciones en **Aprobaciones**, detalle con aprobadores y advertencias en **Trabajos**; no se permite aprobar dos veces con la misma cuenta.
- Pruebas: `backend/test/operations-engine.test.mjs` (nuevo), `operations.test.mjs`, `operations-queue.test.mjs`, `operations-timeout.test.mjs`, `capabilities.test.mjs` y `frontend/test/operations.test.mjs`; `docs/reglas/REGLAS_DESARROLLO.md`, `docs/guias/GUIA_MCP_OPERACIONES.md` y `docs/planes/PLAN_SUB_02_OPERACIONES_CONTROLADAS_WINDOWS.md`.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 138 pruebas totales, 133 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Migración nueva requiere `prisma migrate deploy` (el arranque normal ya ejecuta `runMigrations`).
- Sin secretos registrados. Las pruebas reales de mutación MCP/panel con aprobación múltiple quedan pendientes de autorización explícita y de un recurso reversible concreto en el laboratorio.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: corrección de time_sync Windows (bloque 2AR)

### Objetivo

Corregir el mojibake CP437/OEM en `servers.time_sync.detail`, hacer independiente del idioma la detección de sincronización horaria y dejar el script WinRM validado sintácticamente.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/connectors/winrm-connector.ts`:
  - `timeSync` ejecuta `w32tm.exe /query /status` mediante `ProcessStartInfo` con `StandardOutputEncoding`/`StandardErrorEncoding` usando la página OEM instalada (con fallback 437/Default), evitando el mojibake CP437 (`¢`/`¡`) y decodificando correctamente `Precisión`, `raíz`, `Dispersión`.
  - `configured` y `synchronized` se calculan desde el registro (`W32Time\Parameters\Type`) y el servicio `W32Time` en lugar de buscar la clave inglesa `Source:`, por lo que funciona en Windows en español; se detecta referencia local mediante `LOCL`/`Local CMOS Clock`/`CMOS local`/`Free-running`.
- `backend/test/diagnostics.test.mjs`: prueba de normalización de `time_sync` con detalle Unicode y sin caracteres corruptos.
- Script PowerShell extraído y validado con `System.Management.Automation.Language.Parser` (sintaxis OK).

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 133 pruebas totales, 128 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Observaciones de entorno VMware sin cambio de código: `windows_disk_quotas.volume=null` por WMI en la VM, contadores SMART de horas/errores nulos por firmware virtual, DNS de `example.com` restringido en el laboratorio.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: robustez concurrente de inventario Windows (bloque 2AQ)

### Objetivo

Eliminar respuestas incompletas silenciosas en llamadas concurrentes a `windows_volumes`/`windows_disks`, mejorar la resolución de volumen en cuotas y corregir el muestreo de CPU por proceso.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/connectors/winrm-connector.ts`:
  - `windowsDisks`: reintenta `Get-PhysicalDisk` y, si devuelve vacío o falla, cae a `Win32_DiskDrive` (con `smartAvailable=false`).
  - `windowsVolumes`: reintenta `Get-Volume` y, si falla o devuelve vacío, cae a `Win32_LogicalDisk` incluyendo unidades 2/3/5 (removibles, fijas y CD/UDF) en lugar de solo `DriveType=3`, evitando perder D: UDF en concurrencia.
  - `windowsDiskQuotas`: refuerza la extracción de `Volume` desde `DeviceID`/`DriveLetter`/`Name`/`Caption`, valor CIM/referencia y `Get-CimAssociatedInstance` a `Win32_Volume`.
  - `processes`: para `sortBy=cpu` mide delta real de CPU de `Get-Process` en 400 ms dividido por procesadores lógicos, evitando `cpuPercent=0` sistemático de `Win32_PerfFormattedData`.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 132 pruebas totales, 127 aprobadas, 0 fallidas y 5 omitidas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: ajustes tras re-verificación MCP Windows (bloque 2AP)

### Objetivo

Corregir los hallazgos residuales de la segunda prueba real: truncado falso en archivos UTF-16, IIS no instalado, cuotas de disco, fallback de volúmenes y timeout WinRM bajo carga concurrente.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/connectors/operations-parsers.ts`: `normalizeTextFile` usa el `truncated` declarado por PowerShell y solo compara bytes si falta; corrige `truncated=true` en archivos UTF-16LE pequeños con contenido completo.
- `backend/src/connectors/winrm-connector.ts`: `iisInventory` devuelve `supported=false` con listas vacías si no existe el módulo `WebAdministration` o el servicio `W3SVC`; `windowsVolumes` hace fallback a `Win32_LogicalDisk` también cuando `Get-Volume` devuelve vacío; `windowsDiskQuotas` resuelve `Volume.DeviceID`/`Volume.Name` y `User.Domain\\Name`, deduplica entradas y ordena; timeout de PowerShell de 45 s para consultas (900 s para `installWindowsUpdates`/`installWindowsUpdatesByCategory`).
- `backend/test/diagnostics.test.mjs`: regresión de `readTextFile` UTF-16 con `truncated=false`.
- `docs/guias/GUIA_MCP_OPERACIONES.md`: timeout WinRM documentado en 45 s y actualizaciones en 900 s.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 132 pruebas totales, 127 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Observaciones de entorno no corregidas en código: resolución DNS de `example.com` depende del DNS del laboratorio; contadores SMART `PowerOnHours`/errores pueden ser nulos según firmware NVMe; el muestreo de `PercentProcessorTime` puede devolver 0 en reposo.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: correcciones de diagnóstico MCP Windows (bloque 2AO)

### Objetivo

Corregir los fallos detectados en la prueba MCP real contra Windows Server: búsqueda de logs con límite por defecto, tail_log sin coincidencias, truncado de servicios, codificación UTF-8 de PowerShell, lectura de archivos ocultos/sistema con codificaciones Windows, búsqueda de archivos con comodines/raíz, metadatos de remoting, huella en certificados y metadatos del catálogo.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/connectors/diagnostic-parsers.ts`: `normalizeSearchQuery` valida origen/filtros por separado y usa `validateSearchLimits` (hasta 2000 líneas) en vez de `normalizeLogQuery` (tope 200); corrige `search_logs` con `lines` por defecto 500.
- `backend/src/connectors/operations-parsers.ts`: `matchesFilePattern` con comodines `*`/`?`, `normalizeFileSearch` usa el patrón y respeta `root` devuelto; `CertificateInfo.thumbprint`.
- `backend/src/connectors/winrm-connector.ts`: fuerza UTF-8 en entrada/salida de PowerShell; `Get-LogEvents` devuelve lista vacía si no hay eventos (`NoMatchingEventsFound`); `services` ya no trunca a 100 ni desordena; `readTextFile` usa `FileStream` con `FileShare.ReadWrite`, detecta BOM UTF-8/UTF-16 y cae a codificación ANSI; `searchFiles` devuelve `root`; `listCertificates` incluye `Thumbprint`; limpia `PSComputerName`/`PSShowComputerName`/`RunspaceId` de todas las respuestas WinRM.
- `backend/src/connectors/ssh-connector.ts`: `searchFiles` busca en `request.path` validado dentro de `request.root`, usa comodines y devuelve la raíz correcta; certificados con `thumbprint`.
- `backend/src/interfaces/server-connector.ts`: `CertificateInfo.thumbprint`.
- `backend/src/operations/windows/iis.ts`, `backend/src/capabilities/registry.ts`: metadatos de `certificateThumbprint` y descripción de `operations.request` con justificación/ticket obligatorios.
- `backend/test/diagnostics.test.mjs`: prueba de regresión de búsqueda de logs por defecto, búsqueda de archivos con comodines/raíz y huella de certificado.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 131 pruebas totales, 126 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Nota operativa: si el cliente MCP muestra un listado antiguo de herramientas (por ejemplo 45 tools), reiniciar la sesión/cliente para refrescar `tools/list`; el runtime actual expone 67 capabilities.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: parches, almacenamiento, certificados, IIS, archivos/ACL y diagnóstico de red (bloques 2AI-2AN)

### Objetivo

Implementar en orden los seis frentes acordados: cumplimiento de Windows Update e instalación por categoría, almacenamiento local (SMART, cuotas y extensión de volumen), certificados Windows, IIS (bindings y modo de inicio de AppPools), archivos/shares con ACL y transferencias, y cierre de diagnóstico (traceroute y exportación acotada de eventos).

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- **Parches (2AI)**: `servers.windows_update_compliance` con `Microsoft.Update.Session` (pendientes con categorías/severidad/reinicio y historial de 20), `windows.update.install_by_category` (`security`/`critical`/`definition`, `maxUpdates` 1-20, crítico sin rollback, timeout 900 s) y pruebas en `windows-inventory.test.mjs`, `operations.test.mjs`, `capabilities.test.mjs`.
- **Almacenamiento (2AJ)**: `servers.windows_disks` (`Get-PhysicalDisk` + `Get-StorageReliabilityCounter`), `servers.windows_disk_quotas` (`Win32_DiskQuota`), `windows.volume.extend` (`Resize-Partition` con tamaño objetivo validado, crítico sin rollback), nueva capability `windows.storage` y pruebas de normalización, ejecución/rollback y fallback.
- **Certificados (2AK)**: `servers.windows_certificates` (My/Root/CA con huella, vigencia y clave privada), `windows.certificate.import` (PFX base64 + contraseña en `secretParams` cifrados en reposo, huella SHA-1 validada, rollback elimina el importado) y `windows.certificate.delete` (crítico sin rollback); nueva capability `windows.certificate`.
- **IIS (2AL)**: bindings de `servers.iis_inventory` con `certificateThumbprint` y `sslFlags`; operaciones `windows.iis.binding.add`/`remove` con bloqueo de puertos críticos, HTTPS con certificado y rollback con recreación; `windows.iis.app_pool.set_start_mode` (`ondemand`/`alwaysrunning`) reversible.
- **Archivos y ACL (2AM)**: `FileChangeOperation` ampliado con `write_text_file`, `copy_path`, `move_path` y `delete_path` en contratos, Prisma (migración `20261227070000_file_change_transfer_operations`), GraphQL, validación y servicio; `ServerFilesConnector` y conectores WinRM/SSH (límite 32000 caracteres, destino en la misma raíz, `recursive`/`overwrite`, guardas de raíz y enlaces); nuevas tools MCP `servers.write_text_file`, `servers.copy_path`, `servers.move_path` y `servers.delete_path`; etiquetas y permisos en el panel.
- **Diagnóstico (2AN)**: `servers.network_probe` añade `traceroute` controlado (15 saltos, 20 líneas) en WinRM (`tracert -d -h 15 -w 1000`) y SSH (`traceroute` con fallback `tracepath`); nueva tool `servers.windows_event_export` (`Application`/`System`/`Security`, `maxEvents` 1-100, `level`/`since`, `jsonl`/`csv`, contenido máximo 128 KiB, `truncated`).
- Pruebas actualizadas en `backend/test/operations.test.mjs`, `operations-lifecycle.test.mjs`, `capabilities.test.mjs`, `windows-inventory.test.mjs`, `mcp-files-inventory.test.mjs`, `network-probe.test.mjs` y `frontend/test/operations.test.mjs`; catálogo con 40 operaciones.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 130 pruebas totales, 125 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: dominio completo de usuarios locales Windows con secretos cifrados (bloque 2AH)

### Objetivo

Completar la gestión de usuarios locales de Windows como funcionalidad integral: inventario detallado de usuarios/grupos, crear cuenta, cambiar contraseña, actualizar descripción y eliminar, con contraseñas cifradas en reposo, redactadas en la API y campo `password` en el formulario dinámico.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `contracts/src/index.ts`, `backend/src/operations/controlled-operation.ts` y `backend/src/operations/secret-params.ts` (nuevo): metadatos `writeOnly`/`format` en el esquema JSON, `secretParams` en la definición de operación y helpers `protectOperationParams`/`revealOperationParams`/`redactOperationParamsJson` con AES-256-GCM (`enc:v1:`) y marcador `[redacted]`.
- `backend/src/services/infrastructure-service.ts`: cifrado de parámetros secretos antes de persistir, descifrado solo al ejecutar/reintentar, redacción en `requestOperation`/`getOperation`/`listOperations`/`approve`/`reject`/`cancel`/`retry`, y método `windowsLocalUsers` vía `ConnectorInvocation` preset `inventory`.
- `backend/src/interfaces/server-connector.ts`, `backend/src/interfaces/index.ts` y `backend/src/connectors/winrm-connector.ts`: tipos `WindowsLocalUserInfo`/`WindowsLocalGroupInfo`/`WindowsLocalUsersInventory`/`WindowsLocalUserState`; modos `windowsLocalUsers`, `windowsLocalUserState`, `createWindowsLocalUser`, `setWindowsLocalUserPassword`, `setWindowsLocalUserDescription`, `removeWindowsLocalUser`; validación de contraseña (12-128 ASCII imprimibles) y descripción (máximo 48, sin controles); `Get-LocalUser`/`Get-LocalGroup`/`Get-LocalGroupMember` con fallback CIM.
- `backend/src/operations/windows/identity.ts`: operaciones `windows.local_user.create`, `windows.local_user.set_password`, `windows.local_user.set_description` y `windows.local_user.delete` con `secretParams: ["password"]`, snapshot/rollback donde aplica, bloqueo de cuentas protegidas y de la cuenta del conector de gestión.
- `backend/src/capabilities/registry.ts`: tool `servers.windows_local_users` (`servers:inventory:read`, `supported=false` fuera de Windows).
- `frontend/src/operations.ts` y `frontend/src/organisms/ServerOperations.tsx`: tipo de campo `password` (`writeOnly`/`format: password`), input `type="password"` con `autoComplete="new-password"`, pista de cifrado en reposo y sin recorte del valor.
- `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs`, `backend/test/capabilities.test.mjs`, `backend/test/windows-inventory.test.mjs` y `frontend/test/operations.test.mjs`: cifrado/redacción de contraseñas, ciclo create/password/description/delete con rollback y guardas, normalización WinRM, inventario/auditoría, tool y formulario; catálogo actualizado a 33 operaciones.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 124 pruebas totales, 119 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: dominio firewall completo (perfiles de firewall, perfiles de red y categoría) (bloque 2AG)

### Objetivo

Completar el dominio de firewall/perfiles de red en un bloque de 5 tareas: inventario de perfiles de red, habilitar/deshabilitar perfiles de firewall, acciones por defecto, logging de firewall y cambio de categoría de un perfil de red.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`, `backend/src/interfaces/index.ts`: tipos `WindowsFirewallProfileName`, `WindowsFirewallProfileState`, `WindowsNetworkProfileInfo`, `WindowsNetworkProfilesInventory`, `WindowsNetworkProfileState`; métodos de perfil de firewall y perfil de red en `WindowsFirewallConnector` y `getWindowsNetworkProfiles` en `ServerInventoryConnector`.
- `backend/src/connectors/winrm-connector.ts`: modos `windowsFirewallProfiles`, `windowsFirewallProfileState`, `setWindowsFirewallProfileEnabled`, `setWindowsFirewallProfileDefaults`, `setWindowsFirewallProfileLogging`, `windowsNetworkProfiles`, `windowsNetworkProfileState`, `setWindowsNetworkProfileCategory`; helpers `Get-WindowsFirewallProfile`/`ConvertTo-WindowsFirewallProfileState`/`ConvertTo-WindowsNetworkProfileState` y normalización/validación de nombres, acciones, tamaño de log (1-32767 KB) e índice de interfaz (1-9999).
- `backend/src/operations/windows/firewall.ts`: 4 nuevas operaciones (`windows.firewall.profile.set_enabled`, `windows.firewall.profile.set_defaults`, `windows.firewall.profile.set_logging`, `windows.network_profile.set_category`) con snapshot, rollback, guardas (último perfil habilitado, no abrir tráfico entrante por defecto, no cambiar perfiles de dominio/desconocidos) y riesgo/attempts coherentes.
- `backend/src/services/infrastructure-service.ts` y `backend/src/capabilities/registry.ts`: método `windowsNetworkProfiles` vía `ConnectorInvocation.invoke` preset `inventory`; tool `servers.windows_network_profiles` con permiso `servers:inventory:read`.
- `backend/test/operations.test.mjs`, `backend/test/capabilities.test.mjs` y `backend/test/windows-inventory.test.mjs`: ejecución y rollback de las 4 operaciones, normalización WinRM, inventario/auditoría de perfiles de red, registro de la tool y catálogo actualizado a 29 operaciones.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 122 pruebas totales, 117 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: sesiones locales activas de Windows (bloque 2AF)

### Objetivo

Agregar la tool de solo lectura `servers.windows_sessions` para listar sesiones de inicio de sesión locales activas (interactivas, RDP o en caché) con usuario, dominio, tipo, ID de logon y hora de inicio.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts` e `backend/src/interfaces/index.ts`: tipos `WindowsSessionInfo`/`WindowsSessionsInventory` y método opcional `getWindowsSessions` en `ServerInventoryConnector`.
- `backend/src/connectors/winrm-connector.ts`: modo `windowsSessions` que cruza `Win32_LoggedOnUser` con `Win32_LogonSession` (LogonType 2, 10 y 11), máximo 100 ordenadas por inicio, con normalización de tipo de sesión y fecha ISO UTC.
- `backend/src/services/infrastructure-service.ts` y `backend/src/capabilities/registry.ts`: método `windowsSessions` vía `ConnectorInvocation.invoke` con preset `inventory`; tool `servers.windows_sessions` con permiso `servers:inventory:read` y `supported=false` en conectores sin soporte.
- `backend/test/windows-inventory.test.mjs` y `backend/test/capabilities.test.mjs`: normalización, auditoría `server.inventory.operation` con operación `windows.sessions`, fallback SSH y registro de la tool.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 121 pruebas totales, 116 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: inventario VSS de Windows (bloque 2AE)

### Objetivo

Agregar la tool de solo lectura `servers.windows_vss` para consultar copias de sombra y almacenamiento del Servicio de Instantáneas de Volumen (VSS) en Windows, como base para la cobertura de backups locales.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts` e `backend/src/interfaces/index.ts`: tipos `WindowsShadowCopyInfo`, `WindowsShadowStorageInfo`, `WindowsVssInventory` y método opcional `getWindowsVssInventory` en `ServerInventoryConnector`.
- `backend/src/connectors/winrm-connector.ts`: modo `windowsVss` con `Win32_ShadowCopy` (máximo 50, fechas convertidas desde `ManagementDateTimeConverter`) y `Win32_ShadowStorage` (máximo 50, uso/asignación/máximo); si la consulta falla devuelve `vssAvailable=false`.
- `backend/src/services/infrastructure-service.ts` y `backend/src/capabilities/registry.ts`: método `windowsVss` vía `ConnectorInvocation.invoke` con preset `inventory`; tool `servers.windows_vss` con permiso `servers:inventory:read` y `supported=false` en conectores sin soporte.
- `backend/test/windows-inventory.test.mjs` y `backend/test/capabilities.test.mjs`: normalización, auditoría `server.inventory.operation` con operación `windows.vss`, fallback SSH y registro de la tool.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 121 pruebas totales, 116 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: inventario IIS ampliado con aplicaciones y directorio de logs (bloque 2AD)

### Objetivo

Ampliar `servers.iis_inventory` con aplicaciones IIS (`Get-WebApplication`) y directorio de logs por sitio, manteniendo la normalización y el límite de elementos.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: `IisSiteInfo.logDirectory`, nuevo `IisApplicationInfo` y `IisInventory.applications`.
- `backend/src/connectors/winrm-connector.ts`: modo `iisInventory` consulta `logFile.directory`, `Get-WebApplication` (máximo 200) y normaliza `siteName`, `path`, `applicationPool`, `physicalPath`, `enabledProtocols`.
- `backend/src/services/infrastructure-service.ts`: fallback `applications: []` cuando el conector no soporta IIS.
- `backend/src/capabilities/registry.ts`: descripción de `servers.iis_inventory` actualizada.
- `backend/test/operations.test.mjs`: normalización de sitios con `logDirectory`, aplicaciones y pools.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 121 pruebas totales, 116 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: exportación estructurada de política de firewall Windows (bloque 2AC)

### Objetivo

Agregar `servers.windows_firewall_policy` para exportar perfiles de Windows Firewall y reglas base de forma acotada, estructurada y auditable.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts` e `backend/src/interfaces/index.ts`: tipos `WindowsFirewallProfile`, `WindowsFirewallPolicyRule`, `WindowsFirewallPolicy` y método opcional `getWindowsFirewallPolicy` en `ServerInventoryConnector`.
- `backend/src/connectors/winrm-connector.ts`: modo `windowsFirewallPolicy` con `Get-NetFirewallProfile` (acciones por defecto y logging) y `Get-NetFirewallRule` (máximo 500 reglas, indicador `truncated` si hay más), normalización de booleanos y campos.
- `backend/src/services/infrastructure-service.ts` y `backend/src/capabilities/registry.ts`: método `windowsFirewallPolicy` vía `ConnectorInvocation.invoke` con preset `inventory`; tool `servers.windows_firewall_policy` con permiso `servers:inventory:read` y `supported=false` en conectores sin soporte.
- `backend/test/windows-inventory.test.mjs` y `backend/test/capabilities.test.mjs`: exportación de perfiles/reglas, auditoría `server.inventory.operation` con operación `windows.firewall_policy`, fallback SSH y registro de la tool.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 121 pruebas totales, 116 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: inventario de hotfixes instalados en Windows (bloque 2AB)

### Objetivo

Agregar la tool de solo lectura `servers.windows_hotfixes` para consultar los hotfixes instalados en Windows con KB, descripción, captura, instalador y fecha, ordenados del más reciente al más antiguo.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts` e `backend/src/interfaces/index.ts`: tipos `WindowsHotfixInfo`/`WindowsHotfixesInventory` y método opcional `getWindowsHotfixes` en `ServerInventoryConnector`.
- `backend/src/connectors/winrm-connector.ts`: modo `windowsHotfixes` con `Get-HotFix` y fallback a `Win32_QuickFixEngineering` (máximo 100), normalización de fechas ISO, descripción, caption e instalador.
- `backend/src/services/infrastructure-service.ts`, `backend/src/capabilities/registry.ts` y `backend/test/capabilities.test.mjs`: método `windowsHotfixes` mediante `ConnectorInvocation.invoke` con preset `inventory`, tool `servers.windows_hotfixes` con permiso `servers:inventory:read` y `supported=false` en conectores sin soporte.
- `backend/test/windows-inventory.test.mjs`: normalización, auditoría `server.inventory.operation` con operación `windows.hotfixes` y fallback no soportado en SSH.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 121 pruebas totales, 116 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: inventario de roles/features y volúmenes/BitLocker de Windows (bloque 2AA)

### Objetivo

Ampliar el inventario de solo lectura de Windows con roles/features instalados y volúmenes lógicos con uso, salud y estado de BitLocker, reutilizando la capability de inventario y `ConnectorInvocation`.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts` e `backend/src/interfaces/index.ts`: tipos `WindowsFeaturesInventory`/`WindowsVolumesInventory` y métodos opcionales `getWindowsFeatures`/`getWindowsVolumes` en `ServerInventoryConnector`.
- `backend/src/connectors/winrm-connector.ts`: modos `windowsFeatures` (`Get-WindowsFeature` con fallback `Get-WindowsOptionalFeature`, máximo 200 features) y `windowsVolumes` (`Get-Volume`/`Win32_LogicalDisk` y `Get-BitLockerVolume`, máximo 50 volúmenes) con normalización de tamaños, porcentaje usado y BitLocker.
- `backend/src/services/infrastructure-service.ts`: métodos `windowsFeatures` y `windowsVolumes` mediante `ConnectorInvocation.invoke` con preset `inventory`; en conectores sin soporte devuelven `supported=false`.
- `backend/src/capabilities/registry.ts`: nuevas tools `servers.windows_features` y `servers.windows_volumes` con permiso `servers:inventory:read`.
- `backend/test/windows-inventory.test.mjs` y `backend/test/capabilities.test.mjs`: normalización, auditoría `server.inventory.operation`, `supported=false` en SSH y registro de las nuevas tools.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 121 pruebas totales, 116 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: valores allowlisted del Registro de Windows (bloque 2Z)

### Objetivo

Agregar `windows.registry.set_value` para cambiar únicamente valores DWORD 0/1 de una allowlist de Registro de Windows, con snapshot, verificación y rollback; sin permitir rutas ni valores arbitrarios.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts` e `backend/src/interfaces/index.ts`: capability `windows.registry`, tipos `WindowsRegistrySetting`/`WindowsRegistryValueState` y contrato `WindowsRegistryConnector` (`getWindowsRegistryValue`, `setWindowsRegistryValue`).
- `backend/src/connectors/winrm-connector.ts`: modos `windowsRegistryValue`/`setWindowsRegistryValue` sobre allowlist fija (`ClearPageFileAtShutdown`, `LimitBlankPasswordUse`, `RestrictNullSessAccess`), lectura/escritura DWORD 0/1, soporte de creación/eliminación según snapshot y normalización; se registra la capability `windows.registry`.
- `backend/src/operations/windows/registry.ts` y `backend/src/operations/catalog.ts`: operación `windows.registry.set_value` (`change_critical`, `maxAttempts: 1`, `supportsRollback: true`, timeout 30 s), target `registry:<setting>`, snapshot `{ exists, value }`; rollback restaura el valor previo o elimina el valor si estaba ausente.
- `frontend/src/operations.ts`: etiquetas de formulario/opciones para `setting`.
- `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs` y `backend/test/connector-capabilities.test.mjs`: catálogo con 25 operaciones, rechazo de claves fuera de allowlist, cambio y rollback de valor, normalización WinRM y capability declarada.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 120 pruebas totales, 115 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Sin secretos registrados.

## Acuerdos de arquitectura — 2026-12-27 — Soluciones de la skill `improve-codebase-architecture` y guía de reutilización

### Objetivo

Dejar asentado qué problemas resolvió la revisión de arquitectura (`improve-codebase-architecture` + `codebase-design`) y qué module debe reutilizarse en cada momento para que las próximas operaciones, capabilities, cambios de cola o pantallas no reintroduzcan duplicación.

### Qué solucionamos con la skill (candidatos 1–6 + fixes)

1. **Candidato 1 — lifecycle de operación en module profundo**: cada operación controlled vive en `backend/src/operations/windows/*.ts` o `linux.ts` y declara metadata + schema + `connectorCapability` + `readState` + `requestedValue` + `validateState` + `apply` + `supportsRollback`/`resultExtras` mediante `defineOperation<Id, Capability>` (`controlled-operation.ts`). `catalog.ts` solo agrega y expone; `InfrastructureService` orquesta genéricamente preflight, aprobación, cola, ejecución, verificación y rollback sin ramas `if (operationId === ...)`.
2. **Candidato 2 — capabilities declaradas de conectores**: se eliminó `ServerOperationConnector` y el sondeo de métodos. Cada conector declara `capabilities: readonly ConnectorCapability[]`; los contratos por dominio viven en `ConnectorCapabilityMap` y se validan con `connectorSupports(connector, capability)`. `SshConnector` atraviesa su ejecutor inyectado `this.execute` en todas las operaciones de comando (diagnóstico, archivos, inventario, salud, administración) para pruebas sin sockets; `WinRmConnector` conserva su único `PowerShellRunner`.
3. **Candidato 3 — invocación autorizada unificada**: `backend/src/services/connector-invocation.ts` (`ConnectorInvocation.invoke`, `resolve`, `authorizeServer` + presets `diagnostic`/`files`/`inventory`/`admin` y políticas `adminInvocationPolicy`/`filesInvocationPolicy`) concentra permiso, alcance, capability declarada, descifrado de credenciales, auditoría `server.<scope>.operation|denied|failed`, logging saneado y mapeo a `ConnectorError`. Se eliminaron los cuatro runners duplicados de `InfrastructureService`.
4. **Candidato 4 — invariantes de cola y lease en module propio**: `backend/src/operations/queue.ts` (`OperationQueue`) es dueño de FIFO, bloqueo por servidor, un solo `running` por servidor, ownership del worker, heartbeat, recuperación de leases vencidos, backoff exponencial, agotamiento de intentos, transiciones y auditoría de cola. La persistencia solo implementa `OperationQueueStorage`/`OperationQueueTransaction` (`transaction`, `claimTransaction`, `findClaimCandidates`, `tryLockServer`, `hasRunningOperation`, `updateOperation`, `findStaleRunning`).
5. **Candidato 5 — capabilities declaradas una sola vez**: `backend/src/capabilities/registry.ts` define las 50 herramientas MCP con `defineCapability` (name, description, permission, inputSchema, errorMessage, handler); `mcp-adapter.ts` registra herramientas y `mcp-controller.ts` solo autentica/transporta. `backend/src/validation/inputs.ts` centraliza esquemas Zod compartidos por MCP, REST y `InfrastructureService`; GraphQL mantiene tipos explícitos pero delega la validación en los servicios.
6. **Candidato 6 + fixes de frontend**: `frontend/src/operations.ts` centraliza `interpretOperation` (plan/resumen/resultado/rollback), `operationActions`, `operationFormFields`/`initialOperationValues`/`buildOperationParams` (arrays y números) y `runConfirmedMutation` (confirmar→mutar→avisar→refrescar). `frontend/src/hooks/usePanelResource.ts` unifica carga REST con `AbortController`, error y `UNAUTHORIZED`/expiración. `DashboardPages`, `OperationsHistoryPage`, `OperationWindowsPage`, `useApprovals` y `ServerOperations` consumen el module.
7. **Fixes funcionales acumulados**: el formulario dinámico soporta `array` (lista de KB de `windows.update.install`) y `number|integer` (`delaySeconds` de `windows.power.control`); la operación `windows.power.control` programa reinicio/apagado con tarea reservada `\InfraOps\PowerAction`, verifica la tarea y la cancela en rollback; las operaciones públicas de tareas programadas rechazan esa tarea reservada.

### Qué reutilizar, cuándo y en qué momento

| Momento / necesidad | Reutilizar | Regla / no hacer |
| --- | --- | --- |
| Vas a **agregar una operación controlada** nueva | `defineOperation<Id, Capability>` en `backend/src/operations/windows/*.ts` o `linux.ts`; exportarla y agregarla en `catalog.ts`; declarar `connectorCapability` | No agregar ramas por `operationId` en `InfrastructureService`; no duplicar preflight/apply/rollback en el servicio; el formulario del panel se genera desde `paramsSchema` |
| Necesitas una **capability nueva de conector** (SO/dominio) | Agregar el id a `connectorCapabilityIds`, la interfaz y entrada en `ConnectorCapabilityMap` (`interfaces/server-connector.ts`), implementar en el conector y declarar en `capabilities` | No volver a crear interfaces de métodos opcionales ni sondeos `typeof connector.metodo === "function"`; en SSH usar `this.execute` |
| Vas a **llamar un conector desde el servicio** con auth/auditoría (diagnóstico, archivos, inventario, admin, terminal) | `ConnectorInvocation.invoke(...)` con el preset/policy correspondiente; `resolve(...)` para flujos con auditoría propia (cambio de archivos, terminal); `authorizeServer(...)` para permiso+alcance | No crear nuevos `runAdminOperation`/`runDiagnosticOperation`/etc. ni duplicar `decryptSecret`/auditoría/errores |
| Vas a **tocar cola, worker, reintentos, lease o recuperación** | `OperationQueue` (`backend/src/operations/queue.ts`) y las primitivas de `OperationQueueStorage`; pruebas con `backend/test/helpers/operation-queue-storage.mjs`; contrato PostgreSQL opcional con `TEST_DATABASE_URL` | No poner transiciones, textos de error, backoff ni recuperación en `PrismaInfrastructureRepository`, servicio o fakes de test; no duplicar la máquina de estados |
| Vas a **exponer una tool MCP/capability o validar entrada** | `defineCapability` en `backend/src/capabilities/registry.ts`; esquemas compartidos en `backend/src/validation/inputs.ts` (usados también por REST y servicio) | No registrar `server.registerTool` directo en `mcp-controller` ni repetir límites/regex en controladores o servicio; GraphQL solo declara tipos y delega validación |
| Vas a **cambiar el panel de operaciones, aprobaciones, trabajos o ventanas** | `frontend/src/operations.ts` (`interpretOperation`, `operationActions`, `operationFormFields`, `buildOperationParams`, `runConfirmedMutation`) y `usePanelResource` para GET REST | No duplicar `parsePlan`, títulos/result/rollback, `confirm→mutate→toast→refresh`, `AbortController`/sesión expirada; arrays y números ya se renderizan desde `paramsSchema` |
| Vas a **escribir pruebas** de estos flujos | Pruebas puras del module (`operations-lifecycle.test.mjs`, `operations-queue-module.test.mjs`, `capabilities.test.mjs`, `connector-capabilities.test.mjs`, `frontend/test/operations.test.mjs`) y storage fake; runner inyectado en WinRM/SSH | No replicar reglas de negocio en mocks ni abrir sockets salvo pruebas explícitas de protocolo; el contrato PostgreSQL es opt-in |
| **Terminas un cambio** de ruta/componente/hook, module o capability | Actualizar `docs/reglas/REGLAS_DESARROLLO.md` (tabla de reutilización y reglas afectadas), `docs/registros/CONTEXTO.md` (objetivo, archivos, validación) y planes locales; ejecutar build/lint/test | No registrar secretos, tokens, contraseñas ni material de llaves; validar con `pnpm build`, `pnpm lint`, `$env:OPENSSL_BIN="C:\Program Files\Git\usr\bin\openssl.exe"; pnpm test` |

### Validación de referencia

- `pnpm build` ✅
- `pnpm lint` ✅
- `pnpm test` ✅ — 119 pruebas: 114 aprobadas, 0 fallidas, 5 omitidas (4 por plataforma + 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Contrato PostgreSQL real ejecutado con `TEST_DATABASE_URL=postgresql://infraops@localhost:5432/infraops`: aprobado.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: reinicio/apagado controlado programado (bloque 2Y)

### Objetivo

Agregar la operación crítica `windows.power.control` para programar reinicio o apagado de Windows con aviso configurable, preflight de acción existente, verificación de la tarea programada y rollback por cancelación; además soportar campos numéricos en el formulario dinámico del panel.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts` e `backend/src/interfaces/index.ts`: capability `windows.power`, tipos `WindowsPowerAction`/`ScheduledWindowsPowerState` y contrato `WindowsPowerConnector` (`getScheduledPowerAction`, `schedulePowerAction`, `cancelScheduledPowerAction`).
- `backend/src/connectors/winrm-connector.ts`: modos `scheduledPowerAction`/`schedulePowerAction`/`cancelScheduledPowerAction` con Task Scheduler sobre la tarea reservada `\InfraOps\PowerAction` ejecutando `shutdown.exe /r|/s /t 0 /f /d p:4:1` como SYSTEM; valida acción y aviso 30–3600 s; protección de la ruta reservada `\InfraOps\`.
- `backend/src/operations/windows/power.ts` y `backend/src/operations/catalog.ts`: operación `windows.power.control` (`change_critical`, `maxAttempts: 1`, `supportsRollback: true`, timeout 30 s), preflight exige sin acción programada, verifica acción programada y `scheduledAt` en resultado; rollback cancela la tarea.
- `backend/src/operations/windows/reserved-tasks.ts` y `backend/src/operations/windows/scheduled-tasks.ts`: bloqueo de la tarea reservada `\InfraOps\PowerAction` en las operaciones públicas de tareas programadas.
- `frontend/src/operations.ts`, `contracts/src/index.ts` y `frontend/src/organisms/ServerOperations.tsx`: soporte de campos `type: number|integer` con `minimum`, `maximum`, `default`, validación entera y render numérico.
- `backend/test/operations.test.mjs`, `backend/test/operations-lifecycle.test.mjs`, `backend/test/connector-capabilities.test.mjs` y `frontend/test/operations.test.mjs`: catálogo con 24 operaciones, programación/cancelación/rollback, conflicto de tarea existente, tarea reservada, normalización WinRM y campos numéricos.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 119 pruebas totales, 114 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: presentación de operaciones en frontend y soporte de listas en formulario dinámico (candidato 6 + fix)

### Objetivo

Centralizar en un module de frontend la interpretación de `OperationRequest`, las acciones permitidas, el mapeo de `paramsSchema` al formulario, el flujo confirmar→mutar→avisar→refrescar y la carga REST con cancelación/expiración; además permitir solicitar `windows.update.install` con lista de KB desde el panel.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `contracts/src/index.ts`: `OperationParamsProperty` incluye `items`, `minItems` y `maxItems` para describir arrays del JSON Schema.
- `frontend/src/operations.ts` (nuevo module): `interpretOperation` (plan, resumen, resultado, rollback), `operationActions`, `operationFormFields`, `initialOperationValues`, `parseOperationListValue`, `buildOperationParams` (soporta `array` como lista separada por coma/espacio/salto de línea con `minItems`/`maxItems`) y `runConfirmedMutation`.
- `frontend/src/hooks/usePanelResource.ts` (nuevo hook): carga REST compartida con `AbortController`, expiración de sesión, error y `reload`.
- `frontend/src/pages/DashboardPages.tsx`, `frontend/src/pages/OperationsHistoryPage.tsx`, `frontend/src/pages/OperationWindowsPage.tsx` y `frontend/src/hooks/useApprovals.ts`: usan el module, el hook y el flujo compartido; se eliminaron helpers duplicados.
- `frontend/src/organisms/ServerOperations.tsx`: elimina etiquetas/labels duplicados, renderiza campos `list` con `TextArea` y envía `params` validados por `buildOperationParams`; el formulario ya soporta `kbArticleIds` de `windows.update.install`.
- `frontend/test/operations.test.mjs` y `frontend/test/ui-standards.test.mjs`: pruebas puras del module (interpretación, permisos, arrays, mutación confirmada) y verificación estática de uso compartido.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 117 pruebas totales, 112 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- `node --test frontend/test/*.test.mjs`: 12 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: capacidades declaradas de conectores e invocación unificada (refactors de arquitectura, candidatos 2 y 3)

### Objetivo

Reemplazar `ServerOperationConnector` (espejo de métodos opcionales) por capabilities declaradas explícitamente en cada conector, con el seam de ejecución SSH atravesando diagnóstico y archivos; y unificar los cuatro runners de invocación del servicio en un module profundo con autorización, auditoría y errores comunes.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: `connectorCapabilityIds`, `ConnectorCapability`, interfaces por capability (`WindowsServiceConnector`, `WindowsFirewallConnector`, `WindowsScheduledTaskConnector`, `WindowsIisConnector`, `WindowsIdentityConnector`, `WindowsProcessConnector`, `WindowsUpdateConnector`, `LinuxSysctlConnector`, `LinuxSystemdConnector`), `ConnectorCapabilityMap`, `connectorSupports` y `ServerConnector.capabilities`; se eliminó `ServerOperationConnector`.
- `backend/src/connectors/ssh-connector.ts` y `backend/src/connectors/winrm-connector.ts`: declaran `capabilities` y se implementan contra interfaces de capability; `SshConnector` usa `this.execute` en todos los métodos (diagnóstico, archivos, inventario, salud y administración) para permitir tests sin sockets.
- `backend/src/operations/controlled-operation.ts` y módulos de operaciones: `defineOperation<Id, Capability>` tipa el conector con su capability y reemplaza `connectorMethods` por `connectorCapability`; el orquestador valida únicamente la capability declarada.
- `backend/src/services/errors.ts`: errores de dominio compartidos para evitar ciclos con el module de invocación.
- `backend/src/services/connector-invocation.ts`: `ConnectorInvocation` (`authorizeServer`, `resolve`, `invoke`), presets `diagnostic`/`files`/`inventory`/`admin` y políticas `adminInvocationPolicy`/`filesInvocationPolicy`; concentra permiso, alcance, capability declarada, credenciales, auditoría y clasificación de errores.
- `backend/src/services/infrastructure-service.ts`: eliminados los cuatro runners y resolvedores duplicados; las llamadas usan `connectorInvocation.invoke`, `executeFileChange`/`openTerminal` usan `resolve` y `operationConnector` valida `connectorCapability`.
- `backend/test/connector-capabilities.test.mjs`: capabilities declaradas, cobertura del catálogo, seam SSH sin sockets y pruebas unitarias de `ConnectorInvocation`.
- Mocks de pruebas (`operations`, `operations-queue`, `operations-timeout`, `admin-tools`, `mcp-diagnostics`, `mcp-files-inventory`, `network-probe`, `panel`, `terminal`, `operations-lifecycle`) actualizados con `capabilities` declaradas.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 111 pruebas totales, 106 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- `node --test backend/test/connector-capabilities.test.mjs`: 4 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: invariantes de cola y lease en module propio (refactor de arquitectura, candidato 4)

### Objetivo

Concentrar en un module las invariantes de cola y lease (reclamo FIFO, un `running` por servidor, ownership del lease, heartbeat, recuperación de leases vencidos, backoff, agotamiento de intentos, transiciones y auditoría de cola), dejando la persistencia reducida a primitivas transaccionales.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- Nuevo module: `backend/src/operations/queue.ts` (`OperationQueue`, `OperationQueueStorage`, `OperationQueueTransaction`, `OperationQueueRecord`, `OperationExecutionOutcome`, constantes de error de lease y política de reintentos).
- `backend/src/services/infrastructure-service.ts`: `processNextQueuedOperation` delega en `OperationQueue.processNext`; se eliminaron del servicio el heartbeat, la cadencia de recuperación, el cálculo de backoff y las transiciones/auditorías de cola.
- `backend/src/interfaces/infrastructure-repository.ts` y `backend/src/models/prisma-infrastructure-repository.ts`: `InfrastructureRepository` extiende `OperationQueueStorage`; el repositorio Prisma solo implementa `transaction`/`claimTransaction` y las primitivas `findClaimCandidates`, `tryLockServer`, `hasRunningOperation`, `updateOperation` y `findStaleRunning` (sin reglas de negocio, textos de error ni decisiones de reintento).
- `backend/test/helpers/operation-queue-storage.mjs`: storage fake mínimo con transacciones serializadas para pruebas.
- `backend/test/operations-queue-module.test.mjs`: pruebas directas del module (FIFO, bloqueo por servidor, ownership de lease, heartbeat, backoff, agotamiento, recuperación y auditoría).
- `backend/test/operations-queue.test.mjs`, `backend/test/operations-timeout.test.mjs` y `backend/test/operations.test.mjs`: usan el storage fake en lugar de duplicar máquinas de estado.
- `backend/test/operations-queue-postgres.test.mjs`: contrato opcional contra PostgreSQL real con `TEST_DATABASE_URL` (crea y limpia sus propios registros).

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 107 pruebas totales, 102 aprobadas, 0 fallidas y 5 omitidas (4 por plataforma y 1 contrato PostgreSQL sin `TEST_DATABASE_URL`).
- `node --test backend/test/operations-queue-postgres.test.mjs` con `TEST_DATABASE_URL=postgresql://infraops@localhost:5432/infraops`: aprobado contra PostgreSQL real.
- `node --test backend/test/operations-queue-module.test.mjs`: 5 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: capabilities expuestas declaradas una sola vez (refactor de arquitectura, candidato 5)

### Objetivo

Definir cada capability MCP una sola vez (nombre, descripción, permiso, validación de entrada, mensaje de error y handler) y compartir los esquemas de entrada entre MCP, REST y el servicio, eliminando la repetición de límites de justificación/ticket, ventanas, diagnóstico, archivos, inventario y auditoría.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- Nuevo contrato: `backend/src/capabilities/contract.ts` (`CapabilityDefinition`, `RegisteredCapability`, `CapabilityContext`, `defineCapability`; `invoke` revalida la entrada y delega en el handler).
- Registro único de 50 capabilities MCP: `backend/src/capabilities/registry.ts` (name, description, permission, inputSchema, errorMessage, handler) y `backend/src/capabilities/index.ts`.
- Adaptador MCP: `backend/src/capabilities/mcp-adapter.ts` registra las herramientas en `McpServer`, serializa resultados y sanea errores; `backend/src/controllers/mcp-controller.ts` queda solo con autenticación, transporte y contexto de usuario.
- Esquemas compartidos: `backend/src/validation/inputs.ts` (operaciones, ventanas, puertos/procesos/logs, archivos/ACL, inventario, auditoría, probe de red, servicio/acción).
- REST y dominio usan los mismos esquemas: `backend/src/controllers/operations-controller.ts`, `backend/src/controllers/audit-controller.ts` y `backend/src/services/infrastructure-service.ts` (`requestOperation`, `createOperationWindow`, `requestServiceAction`, diagnóstico, archivos, inventario y auditoría).
- `backend/test/capabilities.test.mjs`: cobertura de las 50 capabilities, permisos válidos, contrato uniforme, validación compartida MCP/REST y ejecución vía `invoke`.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 101 pruebas totales, 97 aprobadas, 0 fallidas y 4 omitidas por plataforma.
- `node --test backend/test/capabilities.test.mjs`: 3 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: lifecycle de operaciones controladas en módulos por operación (refactor de arquitectura, candidato 1)

### Objetivo

Consolidar el conocimiento completo de cada operación controlada (conector requerido, lectura de estado, valor solicitado, precondiciones, aplicación, rollback y extras de resultado) en módulos de operación, dejando `InfrastructureService` como orquestador genérico de plan/aprobación/cola/verificación/rollback.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- Nuevo contrato profundo: `backend/src/operations/controlled-operation.ts` (`ControlledOperation`, `OperationContext`, `OperationState`, `OperationApplyOptions`, `OperationPreconditionError`, `parseControlledOperationParams`).
- Módulos de operación por dominio: `backend/src/operations/windows/firewall.ts`, `backend/src/operations/windows/services.ts`, `backend/src/operations/windows/scheduled-tasks.ts`, `backend/src/operations/windows/iis.ts`, `backend/src/operations/windows/identity.ts`, `backend/src/operations/windows/host.ts` y `backend/src/operations/linux.ts`.
- `backend/src/operations/catalog.ts`: agrega las definiciones de los módulos, conserva metadatos/JSON Schema para REST/GraphQL/MCP y reexporta helpers, guards y contratos.
- `backend/src/services/infrastructure-service.ts`: elimina ramas por operación (`operationConnector`, `readOperationState`, `applyOperationState`, `operationRequestedValue`, guards de firewall, precondiciones de solicitud/ejecución y armado de resultado); valida los métodos declarados en `connectorMethods`, ejecuta `readState → validateState → apply → readState` y decide rollback según `supportsRollback`.
- `backend/test/operations-lifecycle.test.mjs`: catálogo/lifecycle uniforme (23 operaciones), normalización KB, valores compuestos y precondiciones de firewall.

### Resultado y validación

- `pnpm build`: correcto.
- `pnpm lint`: correcto.
- `pnpm test`: 98 pruebas totales, 94 aprobadas, 0 fallidas y 4 omitidas por plataforma.
- `node --test backend/test/operations-lifecycle.test.mjs`: 3 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: instalación controlada de parches Windows Update/WSUS (bloque 2X)

### Objetivo

Instalar parches de Windows Update/WSUS por lista explícita de KB con verificación, timeout extendido y lease renovado durante ejecuciones largas.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/catalog.ts`: operación `windows.update.install` (`change_critical`, `maxAttempts: 1`, `supportsRollback: false`, `timeoutMs: 900000`), esquema de 1–10 KB únicos; catálogo con 23 operaciones.
- `backend/src/interfaces/server-connector.ts` y `backend/src/connectors/winrm-connector.ts`: tipos `WindowsUpdateStatus`/`WindowsUpdateInstallResult`, modos `windowsUpdateStatus` e `installWindowsUpdates` con `Microsoft.Update.Session`, `IUpdateSearcher`, `IUpdateDownloader`, `IUpdateInstaller`, descarga, aceptación de EULA y verificación.
- `backend/src/services/infrastructure-service.ts`: preflight exige todos los KB pendientes, verifica que queden instalados, normaliza KB a mayúsculas, agrega estado al resultado y bloquea ejecución si cambian antes de aplicar.
- `backend/src/config.ts`: `OPERATION_TIMEOUT_MS` pasa a ser techo global opcional; por defecto rige `timeoutMs` de cada operación.
- `backend/src/interfaces/infrastructure-repository.ts`, `backend/src/models/prisma-infrastructure-repository.ts` y `backend/src/services/infrastructure-service.ts`: `extendOperationLease` y heartbeat en el worker cada `lease/3` para operaciones largas.
- `backend/test/operations.test.mjs`: catálogo de 23 operaciones, validaciones KB, instalación aprobada, rechazo de ya instaladas/mezcladas y normalización WinRM.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/operations.test.mjs`: 14 pruebas aprobadas en el archivo.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: crear, actualizar y eliminar tareas programadas (bloque 2W)

### Objetivo

Completar el ciclo de vida de tareas programadas Windows con definiciones validadas, ejecución como SYSTEM, snapshot XML y rollback.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/catalog.ts`: operaciones `windows.scheduled_task.create`, `windows.scheduled_task.update`, `windows.scheduled_task.delete` (`change_critical`, `maxAttempts: 1`, catálogo con 22 operaciones), validación de `.exe` absoluto, bloqueo de shells/LOLBins, argumentos ASCII imprimibles y triggers `startup`/`daily` con `HH:MM`.
- `backend/src/interfaces/server-connector.ts`: tipos `ScheduledTaskDefinition`/`ScheduledTaskSnapshot` y métodos `getScheduledTaskSnapshot`, `registerScheduledTask`, `unregisterScheduledTask`, `restoreScheduledTask`.
- `backend/src/connectors/winrm-connector.ts`: modos `scheduledTaskSnapshot`, `registerScheduledTask`, `unregisterScheduledTask`, `restoreScheduledTask`; `Export-ScheduledTask`, `New-ScheduledTaskAction/Trigger/Principal`, `Register-ScheduledTask`, `Unregister-ScheduledTask`, validación de definición y XML.
- `backend/src/services/infrastructure-service.ts`: preflight de existencia/ausencia, snapshot XML, rollback (unregister/restore), verificación de revalidación antes de aplicar y operación de eliminación.
- `backend/test/operations.test.mjs`: catálogo de 22 operaciones, programa protegido, trigger diario sin hora, creación, duplicado, actualización, rollback con snapshot, eliminación, inexistente y normalización WinRM.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/operations.test.mjs`: 13 pruebas aprobadas en el archivo.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: terminación crítica de procesos Windows (bloque 2V)

### Objetivo

Permitir terminar un proceso Windows por PID con aprobación crítica, verificación de nombre para evitar reutilización de PID y denylist de procesos críticos.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/catalog.ts`: operación `windows.process.terminate` (`change_critical`, `maxAttempts: 1`, `supportsRollback: false`), esquema PID/nombre y helper `isProtectedWindowsProcess`; catálogo con 19 operaciones.
- `backend/src/interfaces/server-connector.ts` y `backend/src/connectors/winrm-connector.ts`: modos `windowsProcessState`/`terminateWindowsProcess` con `Win32_Process` y `Stop-Process -Force`; validación de PID/nombre/protegidos y doble verificación de coincidencia.
- `backend/src/services/infrastructure-service.ts`: preflight exige existencia y nombre coincidente; revalidación antes de ejecutar; verificación posterior ausente; sin rollback ni reintentos.
- `backend/test/operations.test.mjs`: catálogo de 19 operaciones, bloqueo de `lsass.exe`, PID inválido, PID/nombre no coincidente, proceso inexistente, terminación aprobada y normalización WinRM.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/operations.test.mjs`: 12 pruebas aprobadas en el archivo.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: historial de trabajos en el panel (bloque 2U)

### Objetivo

Ofrecer una vista dedicada de historial de trabajos de operaciones controladas con estado de cola, intentos, errores y detalle del plan/resultado.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `frontend/src/pages/OperationsHistoryPage.tsx` (nuevo): consulta `GET /api/operations`, filtro por estado, contador de intentos/maxAttempts, creado/finalizado, último error, badge break-glass y `<details>` con objetivo/antes/solicitado/ticket/justificación/resultado.
- `frontend/src/pages/index.ts`, `frontend/src/routes/Router.tsx`: ruta `/trabajos`, entrada **Trabajos** en navegación con permiso `servers:read`.
- `backend/src/app.ts`: ruta SPA `/trabajos`.
- `frontend/test/ui-standards.test.mjs`: comprobación de la vista y sus datos de cola.
- Documentación actualizada en README, guía MCP y reglas de desarrollo.

### Resultado y validación

- `pnpm build`: correcto (contracts, backend y frontend).
- `pnpm lint`: correcto.
- `pnpm test`: suite completa en verde.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: inventario ampliado de Windows (bloque 2T)

### Objetivo

Ampliar el inventario de solo lectura de Windows con datos de sistema operativo, hardware, BIOS/UEFI, licenciamiento y discos físicos.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: tipos `WindowsDetails`, `WindowsOsDetails`, `WindowsHardwareDetails`, `WindowsBiosDetails`, `WindowsLicenseInfo`, `WindowsPhysicalDiskInfo` y método opcional `getWindowsDetails`.
- `backend/src/connectors/winrm-connector.ts`: modo `windowsDetails` con CIM/WMI estructurado (`Win32_OperatingSystem`, `Win32_ComputerSystem`, `Win32_BIOS`, `Win32_Processor`, `Win32_DiskDrive`, `SoftwareLicensingProduct`), límites de 20 licencias/50 discos y normalización.
- `backend/src/services/infrastructure-service.ts`: `windowsDetails` con permiso `servers:inventory:read`, alcance, auditoría `windows.details` y respuesta `supported=false` para no Windows.
- `backend/src/controllers/mcp-controller.ts`: herramienta `servers.windows_details`.
- `backend/test/operations.test.mjs`: prueba de normalización de detalles de Windows.
- Documentación actualizada en README, guía MCP y reglas de desarrollo.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/operations.test.mjs`: 11 pruebas aprobadas en el archivo.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: cancelación en cola y reintento manual seguro (bloque 2S)

### Objetivo

Permitir cancelar solicitudes antes de que el worker las reclame y reintentar operaciones fallidas sin reejecutar el mismo registro de forma insegura.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/models/prisma-infrastructure-repository.ts`: cancelación atómica ampliada a estados `pending` y `queued`; si el worker ya reclamó, no afecta.
- `backend/src/services/infrastructure-service.ts`: `cancelOperation` acepta `queued`; nuevo `retryOperation` que exige operación `failed`, visibilidad y `actions:request`, clona parámetros/justificación/ticket/break-glass creando una nueva solicitud `pending` con preflight y política, y audita `operation.retry.requested`.
- `backend/src/controllers/operations-controller.ts`, GraphQL y MCP: `POST /api/operations/:id/retry`, mutation `retryOperation`, tool `operations.retry`.
- `frontend/src/hooks/useApprovals.ts`, `frontend/src/pages/DashboardPages.tsx` y `frontend/src/routes/panel.tsx`: botón **Cancelar en cola** para solicitudes propias encoladas y **Reintentar** para fallidas propias (con confirmación y nueva solicitud).
- `backend/test/operations.test.mjs`: pruebas de cancelación `queued`, rechazo de reintento no fallido, clonado de parámetros/metadatos, auditoría `operation.retry.requested` y cancelación de la nueva solicitud.

### Resultado y validación

- `pnpm build`: correcto.
- `node --test backend/test/operations.test.mjs backend/test/operations-timeout.test.mjs backend/test/operations-queue.test.mjs`: 15 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: administración de ventanas de operación en el panel (bloque 2R)

### Objetivo

Permitir a administradores crear, listar y eliminar ventanas de mantenimiento y congelamiento desde el panel sin usar REST manualmente.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `frontend/src/pages/OperationWindowsPage.tsx` (nuevo): formulario y tabla de ventanas globales/por servidor, tipos mantenimiento/congelamiento, fechas `datetime-local` convertidas a UTC, estado activa/programada, confirmación propia y feedback global.
- `frontend/src/routes/settings.tsx` y `frontend/src/routes/Router.tsx`: nueva pestaña **Ventanas de operación** en **Configuración** y ruta `/configuracion/ventanas` protegida por `settings:manage`.
- `frontend/test/ui-standards.test.mjs`: comprobación de la nueva sección y formulario.
- Documentación actualizada en README, guía MCP y reglas de desarrollo.

### Resultado y validación

- `pnpm build`: correcto (contracts, backend y frontend).
- `pnpm test`: suite completa en verde.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: modificación controlada de reglas de firewall (bloque 2Q)

### Objetivo

Permitir modificar acción (`allow`/`block`) o perfil de una regla existente de Windows Firewall con snapshot, verificación y rollback, protegiendo el acceso de administración.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/catalog.ts`: operación `windows.firewall.rule.update` (catálogo con 18 operaciones, `maxAttempts: 2`, reversible).
- `backend/src/interfaces/server-connector.ts`: tipo `FirewallRuleUpdateRequest` y método `updateFirewallRule`.
- `backend/src/connectors/winrm-connector.ts`: modo `updateFirewallRule` con `Set-NetFirewallRule`; restauración de snapshot existente aplicando solo propiedades cambiadas.
- `backend/src/services/infrastructure-service.ts`: verificación canónica `<action>|<profile>`, snapshot/rollback, guarda contra cambiar a bloqueo reglas que cubran puertos críticos y soporte de valor solicitado dependiente del estado previo.
- `backend/test/operations.test.mjs`: catálogo de 18 operaciones, rechazo sin cambios, actualización acción/perfil, bloqueo de cambio crítico a bloqueo, rollback y normalización WinRM.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/operations.test.mjs`: 10 pruebas aprobadas en el archivo.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: inventario IIS de sitios, bindings y pools (bloque 2P)

### Objetivo

Exponer inventario de solo lectura de IIS en Windows (sitios, bindings, ruta física y pools con estado) para operar con contexto antes de reciclar o detener recursos.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/server-connector.ts`: tipos `IisSiteBinding`, `IisSiteInfo`, `IisAppPoolInfo`, `IisInventory` y método opcional `getIisInventory`.
- `backend/src/connectors/winrm-connector.ts`: modo `iisInventory` con `Get-Website`/bindings y `Get-ChildItem IIS:\AppPools`/`Get-WebAppPoolState`, límites de 100 sitios/pools y 50 bindings, normalización a minúsculas.
- `backend/src/services/infrastructure-service.ts`: `iisInventory` con permiso `servers:inventory:read`, alcance y auditoría `server.inventory.operation` (`iis.inventory`); en conectores sin IIS devuelve `supported=false`.
- `backend/src/controllers/mcp-controller.ts`: herramienta `servers.iis_inventory`.
- `backend/test/operations.test.mjs`: prueba de normalización del inventario IIS.
- Documentación actualizada en README, guía MCP y reglas de desarrollo.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/operations.test.mjs`: 10 pruebas aprobadas en el archivo.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: reciclaje controlado de pools IIS (bloque 2O)

### Objetivo

Permitir reciclar un pool de aplicaciones IIS iniciado mediante aprobación, dejando claro que reinicia sus procesos de trabajo y no es reversible.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/catalog.ts`: operación `windows.iis.app_pool.recycle` (`change_critical`, `maxAttempts: 1`, `supportsRollback: false`; catálogo con 17 operaciones).
- `backend/src/interfaces/server-connector.ts` y `backend/src/connectors/winrm-connector.ts`: modo `recycleIisAppPool` con `Get-WebAppPoolState`/`Restart-WebAppPool` y espera acotada a estado `started`.
- `backend/src/services/infrastructure-service.ts`: preflight exige pool `started`, verifica estado posterior, no intenta rollback (`rollback: "not_supported"`) y no reintenta.
- `backend/test/operations.test.mjs`: catálogo de 17 operaciones, rechazo de pool detenido, reciclaje aprobado y normalización WinRM.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/operations.test.mjs backend/test/operations-timeout.test.mjs backend/test/operations-queue.test.mjs`: 14 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: diagnóstico de red acotado (bloque 2N)

### Objetivo

Agregar diagnóstico de red controlado desde el servidor (ping, DNS y comprobación TCP puntual) sin shell libre ni escaneo masivo, reutilizando permisos de diagnóstico y auditoría existentes.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/network-probe.ts` (nuevo): validación de modo (`ping`/`dns`/`tcp`), destino IP/hostname sin opciones/metacaracteres y puerto TCP 1-65535.
- `backend/src/interfaces/server-connector.ts`: `NetworkProbeResult` y método `networkProbe`.
- `backend/src/connectors/ssh-connector.ts`: ping con `ping -c 3 -W 2`, DNS con `getent ahosts` y TCP con `/dev/tcp` bajo `timeout 3`, usando `shellQuote`.
- `backend/src/connectors/winrm-connector.ts`: modo `networkProbe` con `System.Net.NetworkInformation.Ping`, `System.Net.Dns` y `TcpClient.ConnectAsync` con espera de 3 s.
- `backend/src/services/infrastructure-service.ts`: `networkProbe` con `servers:diagnostics:read`, alcance y auditoría `server.diagnostic.operation`.
- `backend/src/controllers/mcp-controller.ts`: herramienta `servers.network_probe`.
- `backend/test/network-probe.test.mjs` (nuevo): validación, SSH/WinRM normalizados y servicio con permisos/auditoría.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/network-probe.test.mjs`: 3 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: salvaguarda de puertos críticos en operaciones de firewall

### Objetivo

Evitar que una regla de firewall bloquee o elimine el acceso de administración al servidor (puerto de gestión/WinRM, RDP).

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/services/infrastructure-service.ts`: validación `assertSafeFirewallContext` en solicitud y ejecución; rechaza reglas entrantes `block` TCP/UDP sin puerto concreto o que cubran `server.port`, 3389, 5985 o 5986 (incluidos rangos); rechaza deshabilitar/eliminar reglas entrantes `allow` que cubran esos puertos o todos; lee snapshot también para `set_enabled`.
- `backend/src/controllers/operations-controller.ts`: límite de creación de solicitudes ampliado a 300/15 min para soportar mayor volumen.
- `backend/test/operations.test.mjs`: pruebas de bloqueo de puerto de gestión, RDP, rangos, bloqueo total, deshabilitar y eliminar regla crítica.
- Documentación actualizada en `GUIA_MCP_OPERACIONES.md` y `REGLAS_DESARROLLO.md`.

### Resultado y validación

- `pnpm build`: correcto.
- `node --test backend/test/operations.test.mjs backend/test/operations-timeout.test.mjs backend/test/operations-queue.test.mjs`: 14 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: eliminación de reglas de firewall con snapshot y rollback (bloque 2M)

### Objetivo

Completar la eliminación controlada de reglas de Windows Firewall guardando un snapshot previo que permita recrear la regla si la operación falla.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/catalog.ts`: operación `windows.firewall.rule.delete` (catálogo con 16 operaciones, `maxAttempts: 1`, reversible).
- `backend/src/interfaces/server-connector.ts`: tipo `FirewallRuleSnapshot` y métodos `getFirewallRuleSnapshot`/`restoreFirewallRule`.
- `backend/src/connectors/winrm-connector.ts`: modos `firewallRuleSnapshot` y `restoreFirewallRule`; snapshot de dirección/acción/perfil/protocolo/puerto/remoto/programa/servicio/descripción y recreación idempotente con `New-NetFirewallRule`.
- `backend/src/services/infrastructure-service.ts`: preflight exige regla existente, guarda snapshot en el plan, elimina, verifica ausencia y restaura snapshot en rollback; `applyOperationState` acepta snapshot previo.
- `backend/test/operations.test.mjs`: catálogo de 16 operaciones, eliminación correcta, rechazo si no existe, rollback con `restoreFirewallRule` y normalización WinRM.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/operations.test.mjs backend/test/operations-timeout.test.mjs backend/test/operations-queue.test.mjs`: 14 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: ejecución controlada de tareas programadas (bloque 2L)

### Objetivo

Permitir ejecutar inmediatamente una tarea programada habilitada con aprobación, dejando explícito que es una operación crítica no reversible y sin reintentos automáticos.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/catalog.ts`: operación `windows.scheduled_task.run` (`change_critical`, `maxAttempts: 1`, validación de tarea/ruta) y helper `operationSupportsRollback` (catálogo con 15 operaciones).
- `backend/src/interfaces/server-connector.ts` y `backend/src/connectors/winrm-connector.ts`: modos `scheduledTaskRunState`/`runScheduledTask` con `Get-ScheduledTask`/`Start-ScheduledTask`, bloqueo de tareas deshabilitadas y normalización.
- `backend/src/services/infrastructure-service.ts`: preflight rechaza tareas no habilitadas, ejecución, verificación, `supportsRollback: false` y `rollback: "not_supported"` al fallar; el catálogo expone `supportsRollback`.
- `contracts/src/index.ts` y `frontend/src/organisms/ServerOperations.tsx`: campo `supportsRollback` y aviso **Sin rollback automático** en el formulario.
- `backend/test/operations.test.mjs`: catálogo de 15 operaciones, rechazo de tarea deshabilitada, ejecución aprobada y normalización WinRM.

### Resultado y validación

- `pnpm build`: correcto.
- `node --test backend/test/operations.test.mjs backend/test/operations-timeout.test.mjs backend/test/operations-queue.test.mjs`: 13 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: control de sitios y pools IIS (bloque 2K)

### Objetivo

Ampliar cobertura Windows Server con inicio/detención controlada de sitios y pools de aplicaciones IIS mediante operaciones enumeradas, verificadas y reversibles.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/catalog.ts`: operaciones `windows.iis.site.set_state` y `windows.iis.app_pool.set_state` con validación estricta de nombres y estados `started`/`stopped` (catálogo con 14 operaciones).
- `backend/src/interfaces/server-connector.ts`: tipos `IisSiteState`, `IisAppPoolState`, `IisResourceState` y métodos opcionales de operación.
- `backend/src/connectors/winrm-connector.ts`: modos `iisSiteState`, `setIisSiteState`, `iisAppPoolState`, `setIisAppPoolState`; PowerShell con `WebAdministration` (`Get-Website`, `Start-Website`, `Stop-Website`, `Get-WebAppPoolState`, `Start-WebAppPool`, `Stop-WebAppPool`).
- `backend/src/services/infrastructure-service.ts`: preflight/ejecución/verificación/rollback de estado IIS.
- `backend/test/operations.test.mjs`: catálogo de 14 operaciones, validaciones, solicitud/aprobación de sitio y pool IIS y normalización WinRM.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/operations.test.mjs backend/test/operations-timeout.test.mjs backend/test/operations-queue.test.mjs`: 12 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Corrección de Docker Compose en modo desarrollo

### Objetivo

Corregir el stack de Docker Compose que quedaba atrapado en el asistente de instalación y terminaba usando PostgreSQL embebido en lugar del PostgreSQL del compose.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/runtime/runtime-config.ts`: overrides por entorno `INFRAOPS_INSTALLED` (fuerza modo instalado sin asistente) e `INFRAOPS_DATABASE_MODE` (`external` usa `DATABASE_URL` o la URL almacenada; `embedded` fuerza embebido).
- `docker-compose.yml`: el servicio `app` define `INFRAOPS_INSTALLED=true` e `INFRAOPS_DATABASE_MODE=external`.
- `.env.example`: documentadas ambas variables.
- `backend/test/runtime-config.test.mjs`: pruebas de los overrides.
- `README.md`: aclarado el arranque de Compose con `INFRAOPS_INSTALLED=true` y base externa.

### Resultado y validación

- `pnpm build` y `pnpm lint`: correctos.
- `node --test backend/test/runtime-config.test.mjs`: 8 pruebas aprobadas.
- `docker compose up -d --build`: contenedor `app` saludable, sin PostgreSQL embebido; login local con `admin@infraops.test` responde `200` con sesión. Se rotó la contraseña local de Compose para alinear los usuarios sembrados existentes con el volumen de runtime. Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: cuentas locales y RDP en allowlist (bloque 2J)

### Objetivo

Ampliar cobertura Windows con habilitación/deshabilitación de cuentas locales y control reversible de RDP mediante una clave de Registro en allowlist.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/catalog.ts`: operaciones `windows.local_user.set_enabled` y `windows.rdp.set_enabled` (riesgo crítico), validación de cuentas locales y bloqueo de cuentas integradas protegidas.
- `backend/src/interfaces/server-connector.ts`: tipos `LocalUserEnabledState`, `RdpEnabledState` y métodos opcionales de operación.
- `backend/src/connectors/winrm-connector.ts`: modos `localUserState`, `setLocalUserEnabled`, `rdpState`, `setRdpEnabled`; `Get-LocalUser`/`Enable-LocalUser`/`Disable-LocalUser` y única clave `fDenyTSConnections` con `Get-ItemProperty`/`Set-ItemProperty`.
- `backend/src/services/infrastructure-service.ts`: preflight/ejecución/verificación/rollback para ambas operaciones.
- `backend/test/operations.test.mjs`: catálogo ampliado a 12 operaciones, pruebas de cuentas protegidas, cuenta local, RDP en allowlist y normalización WinRM.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/operations.test.mjs backend/test/operations-timeout.test.mjs backend/test/operations-queue.test.mjs`: 11 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: ventanas de mantenimiento, congelamiento y break-glass (bloque 2I)

### Objetivo

Permitir programar ventanas de mantenimiento y congelamientos por servidor o globales, bloquear solicitudes/aprobaciones fuera de política y habilitar break-glass auditado exclusivo de Root.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/prisma/schema.prisma` y migración `20261227060000_operation_windows`: modelo `OperationWindow`, enum `WindowKind`, columna `break_glass` en `operation_requests`.
- `backend/src/types/domain.ts` y `contracts/src/index.ts`: `OperationWindow`, `OperationWindowKind` y `breakGlass` en `OperationRequest`.
- `backend/src/interfaces/infrastructure-repository.ts` y `backend/src/models/prisma-infrastructure-repository.ts`: listado/creación/eliminación de ventanas y persistencia de `breakGlass`.
- `backend/src/services/infrastructure-service.ts`: CRUD de ventanas (`settings:manage`), validaciones de fechas/duración, evaluación de congelamiento/ventana en solicitud y aprobación, break-glass solo Root con auditoría `operation.break_glass.used`.
- `backend/src/controllers/operations-controller.ts`: `GET/POST /api/operations/windows`, `DELETE /api/operations/windows/:id` y `breakGlass` en solicitudes.
- `backend/src/controllers/mcp-controller.ts`: `breakGlass` opcional en `operations.request`.
- `backend/src/graphql/schema.ts` y `backend/src/controllers/graphql-controller.ts`: queries/mutaciones de ventanas y campo `breakGlass`.
- `frontend/src/organisms/ServerOperations.tsx`: opción break-glass visible solo para Root.
- `frontend/src/hooks/useApprovals.ts` y `frontend/src/pages/DashboardPages.tsx`: consulta y etiqueta `Break-glass` en **Aprobaciones**.
- `backend/test/operations.test.mjs`, `backend/test/operations-timeout.test.mjs` y `backend/test/operations-queue.test.mjs`: pruebas de ventanas, congelamiento, mantenimiento, break-glass y mocks actualizados.

### Resultado y validación

- `pnpm build`: correcto.
- `node --test backend/test/operations.test.mjs backend/test/operations-timeout.test.mjs backend/test/operations-queue.test.mjs`: 10 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: cola persistente de operaciones y worker (bloque 2H)

### Objetivo

Mover la ejecución de operaciones aprobadas a una cola persistente en PostgreSQL con worker, reclamación segura ante múltiples peticiones, serialización por servidor, recuperación de leases, reintentos acotados y apagado ordenado.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/prisma/schema.prisma` y migraciones `20261227040000_operation_queue_enum` + `20261227050000_operation_queue`: estados `queued`/`running`, campos `attempts`, `max_attempts`, `available_at`, `locked_at`, `worker_id`, `last_error`; índice de cola, índice único parcial de una operación `running` por servidor y migración de `approved` históricos a `queued`.
- `backend/src/models/prisma-infrastructure-repository.ts`: aprobación encola (`queued`), `claimOperation` con `FOR UPDATE SKIP LOCKED` + advisory lock por servidor + `NOT EXISTS running`, `recoverStaleOperations`, `requeueOperation` y `finishOperation` con verificación de `workerId` (evita escrituras de workers con lease perdido).
- `backend/src/services/infrastructure-service.ts`: `approveOperation` solo encola; `processNextQueuedOperation` recupera leases, reclama, ejecuta, reintenta con backoff o finaliza con auditoría (`operation.retry.scheduled`, `operation.succeeded`, `operation.failed`); fallos confirmados con rollback no se reintentan automáticamente.
- `backend/src/operations/worker.ts` (nuevo): `OperationWorker` con concurrencia configurable, poll sin solapamiento, backoff ante errores y parada limpia.
- `backend/src/start.ts` y `backend/src/config.ts`: inicio/parada ordenada del worker y variables `OPERATION_WORKER_CONCURRENCY`, `OPERATION_WORKER_POLL_MS`, `OPERATION_LEASE_TIMEOUT_MS`, `OPERATION_RETRY_BACKOFF_MS`, `OPERATION_MAX_RETRY_BACKOFF_MS`.
- `backend/src/operations/catalog.ts`: `maxAttempts` por operación y expuesto en el catálogo.
- `contracts/src/index.ts`, GraphQL, frontend `Status`/`useApprovals`/`DashboardPages`: estados `queued`/`running` y campos `attempts`, `maxAttempts`, `availableAt`, `lastError`.
- `backend/test/operations-queue.test.mjs` (nuevo): serialización FIFO por servidor, recuperación de lease con reintento y agotamiento, backoff ante error inesperado del worker y arranque/parada de `OperationWorker`.
- `backend/test/operations.test.mjs` y `backend/test/operations-timeout.test.mjs`: adaptados al flujo encolado.

### Resultado y validación

- `pnpm build`: correcto.
- `node --test backend/test/operations.test.mjs backend/test/operations-timeout.test.mjs backend/test/operations-queue.test.mjs`: pruebas de operaciones y cola aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: cancelación segura de solicitudes pendientes (bloque 2G)

### Objetivo

Permitir cancelar solicitudes de operación pendientes antes de su aprobación, de forma atómica y auditada, sin tocar el servidor.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/interfaces/infrastructure-repository.ts` y `backend/src/models/prisma-infrastructure-repository.ts`: `cancelOperation` atómico solo sobre estado `pending`, con control de solicitante/alcance.
- `backend/src/services/infrastructure-service.ts`: `cancelOperation` (solicitante propio o aprobador con alcance), auditoría `operation.cancelled`, rechazo si ya no está pendiente.
- `backend/src/controllers/operations-controller.ts`: `POST /api/operations/:id/cancel`.
- `backend/src/graphql/schema.ts` y `backend/src/controllers/graphql-controller.ts`: mutation `cancelOperation`.
- `backend/src/controllers/mcp-controller.ts`: herramienta `operations.cancel`.
- `frontend/src/hooks/useApprovals.ts`, `frontend/src/pages/DashboardPages.tsx` y `frontend/src/routes/panel.tsx`: botón **Cancelar** para solicitudes pendientes propias con confirmación y toast.
- `backend/test/operations.test.mjs`: pruebas de cancelación REST, GraphQL, auditoría, bloqueo de aprobación posterior y rechazo de cancelar dos veces.

### Resultado y validación

- `pnpm build`: correcto (contracts, backend y frontend).
- `node --test backend/test/operations.test.mjs backend/test/operations-timeout.test.mjs`: 6 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: definición de roles solicitantes y aprobadores

### Objetivo

Dejar documentado qué roles pueden enviar solicitudes de operaciones controladas y quiénes las aprueban.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `docs/guias/GUIA_PERMISOS.md`: roles para solicitudes (Operator solicitante habitual, Admin solicitante/aprobador, Root emergencias/break-glass, Reader sin solicitud), separación solicitante/aprobador, tokens MCP y justificación/ticket obligatorios; matriz de permisos y pantallas actualizada para operaciones controladas.

### Resultado y validación

- Definición alineada con los permisos por defecto existentes (`actions:request` para Root/Admin/Operator; `actions:approve` para Root/Admin) y con el bloqueo de autoaprobación. Sin cambios de código ni secretos.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: justificación y ticket obligatorios (ajuste bloque 2F)

### Objetivo

Exigir justificación y ticket/referencia en toda solicitud de operación para que cualquier cambio —incluidos reinicios— quede atado a un motivo y una tarea o ticket trazable.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/services/infrastructure-service.ts`: validación obligatoria de `justification` y `ticket` antes de crear la solicitud.
- `backend/src/controllers/operations-controller.ts` y `backend/src/controllers/mcp-controller.ts`: ambos campos obligatorios en REST y MCP.
- `frontend/src/organisms/ServerOperations.tsx`: campos marcados como obligatorios y botón deshabilitado hasta completarlos.
- `backend/test/operations.test.mjs` y `backend/test/operations-timeout.test.mjs`: pruebas de rechazo sin metadatos, justificación vacía y solicitudes válidas con metadatos.

### Resultado y validación

- `pnpm build`, `pnpm lint` y `pnpm test` ejecutados; sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: justificación y ticket en solicitudes de operación (bloque 2F)

### Objetivo

Añadir contexto de negocio a las solicitudes de operaciones controladas mediante justificación y ticket/referencia opcionales, visibles para aprobadores y trazables en auditoría.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/prisma/schema.prisma` y `backend/prisma/migrations/20261227030000_operation_request_metadata/migration.sql`: columnas `justification` y `ticket` en `operation_requests`.
- `backend/src/types/domain.ts`, `contracts/src/index.ts`, GraphQL `OperationRequest` y repositorio Prisma: DTO, mapeo y persistencia de `justification`/`ticket`.
- `backend/src/services/infrastructure-service.ts`: validación de longitud/formato y persistencia; `operation.requested` incluye el ticket en detalles.
- `backend/src/controllers/operations-controller.ts` y `backend/src/controllers/mcp-controller.ts`: aceptan `justification` y `ticket` opcionales en REST y MCP.
- `frontend/src/organisms/ServerOperations.tsx`: campos de justificación y ticket en el formulario de solicitud.
- `frontend/src/hooks/useApprovals.ts` y `frontend/src/pages/DashboardPages.tsx`: consulta GraphQL y visualización en la tabla de operaciones controladas de **Aprobaciones**.
- `backend/test/operations.test.mjs` y `backend/test/operations-timeout.test.mjs`: pruebas de metadatos, GraphQL, auditoría y validación de ticket.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/operations.test.mjs backend/test/operations-timeout.test.mjs`: 6 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: formulario dinámico de solicitud en el panel (bloque 2E)

### Objetivo

Permitir solicitar operaciones controladas desde el panel sin usar REST/MCP manualmente, generando el formulario desde el esquema del catálogo.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `contracts/src/index.ts`: tipos `OperationCatalogEntry`, `OperationParamsSchema` y `OperationParamsProperty`.
- `backend/src/services/infrastructure-service.ts`: `/api/operations/catalog` ahora expone `paramsSchema` mediante `z.toJSONSchema(operation.schema)`.
- `frontend/src/organisms/ServerOperations.tsx` (nuevo): consulta el catálogo, filtra operaciones compatibles por SO/conector y disponibilidad, renderiza campos string/boolean/enum desde `paramsSchema`, envía `POST /api/operations` y usa toasts/feedback propio.
- `frontend/src/organisms/index.ts` y `frontend/src/pages/ServerDetailsPage.tsx`: integración de la sección **Operaciones controladas** en el detalle del servidor.
- `frontend/test/ui-standards.test.mjs`: comprueba que el formulario se genera desde `paramsSchema` y usa el catálogo REST.
- `backend/test/operations.test.mjs`: verifica que el catálogo incluye `paramsSchema`.

### Resultado y validación

- `pnpm build`: correcto (contracts, backend y frontend).
- `node --test backend/test/operations.test.mjs`: 6 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: creación de reglas de firewall y membresía de grupos locales (bloque 2D)

### Objetivo

Ampliar la cobertura Windows con creación de reglas de firewall estructuradas y alta/baja de usuarios locales en grupos no críticos, manteniendo preflight, aprobación, verificación, rollback y auditoría.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/catalog.ts`: operaciones `windows.firewall.rule.create` y `windows.local_group.member.add`/`windows.local_group.member.remove`; validación de dirección, acción, protocolo, perfil, puerto y allowlist de grupos locales por SID.
- `backend/src/interfaces/server-connector.ts`: tipos `FirewallRuleCreateRequest`, `LocalGroupMemberState` y métodos opcionales de operaciones de firewall y grupos locales.
- `backend/src/connectors/winrm-connector.ts`: modos `firewallRuleExists`, `createFirewallRule`, `deleteFirewallRule`, `localGroupMemberState` y `setLocalGroupMember`; comandos PowerShell estructurados, validación de rangos/puertos y uso de SID para evitar depender de nombres localizados.
- `backend/src/services/infrastructure-service.ts`: preflight/ejecución/verificación/rollback para las nuevas operaciones; rollback de creación de regla solo elimina si el estado previo era `absent`; errores claros si la regla ya existe.
- `backend/test/operations.test.mjs`: cobertura de catálogo ampliado, validaciones, creación de regla, duplicado rechazado, alta/baja de grupo permitido y normalización WinRM.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/operations.test.mjs backend/test/operations-timeout.test.mjs`: 6 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: servicios Windows, timeout y concurrencia (bloque 2C)

### Objetivo

Ampliar la cobertura Windows del motor de operaciones con control de servicios y modo de inicio, y endurecer la ejecución con timeout duro por operación y bloqueo de operaciones concurrentes por servidor.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `backend/src/operations/catalog.ts`: operaciones `windows.service.control` y `windows.service.set_start_mode`, validación estricta del nombre, denylist de servicios críticos (exportada como `isProtectedWindowsService`) y `timeoutMs` en todas las operaciones.
- `backend/src/interfaces/server-connector.ts`: tipos `WindowsServiceState`, `WindowsServiceAction`, `WindowsServiceStartupType` y métodos opcionales `getWindowsServiceState`, `setWindowsServiceState`, `setWindowsServiceStartupType`.
- `backend/src/connectors/winrm-connector.ts`: modos WinRM `windowsServiceState`, `setWindowsServiceControl`, `setWindowsServiceStartupType`, normalización de estado/modo e invalidación de servicios críticos.
- `backend/src/config.ts`: `operationTimeoutMs` configurable con `OPERATION_TIMEOUT_MS`.
- `backend/src/services/infrastructure-service.ts`: preflight/ejecución/verificación/rollback de servicios Windows, timeout duro con `withTimeout` en preflight, ejecución, verificación y rollback, y mensaje de conflicto si el servidor ya tiene una operación activa.
- `backend/src/models/prisma-infrastructure-repository.ts` y `backend/prisma/migrations/20261227020000_operation_concurrency/migration.sql`: advisory lock por servidor en la aprobación e índice único parcial para una sola operación `approved` por servidor.
- `backend/test/operations.test.mjs` y `backend/test/operations-timeout.test.mjs`: cobertura de servicios Windows, protegidos, conflicto de concurrencia, timeout y rollback.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto (incluye `prisma generate`).
- `node --test backend/test/operations.test.mjs backend/test/operations-timeout.test.mjs`: 5 pruebas aprobadas.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: aprobación de operaciones en panel y GraphQL (bloque 2B)

### Objetivo

Completar la aprobación visual y GraphQL de las operaciones controladas iniciadas en el bloque 2A, para que una segunda persona autorizada pueda revisar el resumen de la operación y aprobarla o rechazarla desde **Aprobaciones**.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`**.
- `contracts/src/index.ts`: tipos `OperationStatus` y `OperationRequest` compartidos con el frontend.
- `backend/src/graphql/schema.ts` y `backend/src/controllers/graphql-controller.ts`: enum `OperationStatus`, tipo `OperationRequest`, queries `operations`/`operation(id)` y mutations `approveOperation`/`rejectOperation` reutilizando el servicio de operaciones.
- `frontend/src/hooks/useApprovals.ts`: consulta GraphQL de operaciones y acciones `approveOperation`/`rejectOperation` con confirmación propia y toasts.
- `frontend/src/pages/DashboardPages.tsx`, `frontend/src/routes/panel.tsx` y `frontend/src/atoms/Status.tsx`: sección **Operaciones controladas** en **Aprobaciones**, resumen desde `planJson`, resultado legible, botones solo para aprobadores que no son el solicitante y contador de pendientes combinado.
- `backend/test/operations.test.mjs`: cobertura de query GraphQL `operations` y mutation `rejectOperation`.

### Resultado y validación

- `pnpm build`: correcto (contracts, backend y frontend).
- `pnpm lint`: sin errores.
- `node --test backend/test/operations.test.mjs`: 3 pruebas aprobadas.
- Suite completa ejecutada con `OPENSSL_BIN` sin fallos en las pruebas afectadas. Sin secretos registrados.

## Avance — 2026-12-27 — Fase 3 / Subplan 03: operaciones controladas Linux (bloque 3A)

### Objetivo

Iniciar el Subplan 03 reutilizando el motor de operaciones controladas del Subplan 02 para cubrir operaciones Linux frecuentes: parámetros `sysctl` en allowlist y ciclo de vida de unidades systemd con verificación y rollback.

### Archivos involucrados y rama

- Rama activa: **`feature/cobertura-empresarial`** (única rama del plan maestro).
- `backend/src/operations/catalog.ts`: nuevas operaciones `linux.sysctl.set`, `linux.systemd.unit.set_enabled` y `linux.systemd.unit.set_active` (esquemas Zod estrictos, allowlist y rangos).
- `backend/src/interfaces/server-connector.ts`: tipos `SysctlValueState`, `SystemdUnitActiveState`, `SystemdUnitAction` y métodos opcionales de operación en `ServerOperationConnector`.
- `backend/src/connectors/ssh-connector.ts`: métodos `getSysctlValue`, `setSysctlValue`, `getSystemdUnitEnabledState`, `setSystemdUnitEnabled`, `getSystemdUnitActiveState` y `setSystemdUnitActive` con comandos fijos, validación estricta y ejecutor inyectable para pruebas.
- `backend/src/services/infrastructure-service.ts`: preflight/ejecución/verificación/rollback para las operaciones Linux; el rollback se intenta siempre que se haya capturado el estado previo, incluidos `restart`/`reload` sobre unidades activas.
- `backend/test/operations.test.mjs`: pruebas del catálogo ampliado, validaciones Linux, solicitud/aprobación, ejecución, rollback y comandos SSH.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `node --test backend/test/operations.test.mjs`: 3 pruebas aprobadas, 0 fallidas.
- La UI de aprobaciones y la matriz ampliada de distros/laboratorio quedan para siguientes bloques del Subplan 03. Sin secretos registrados.

## Avance — 2026-12-27 — Corrección de estrategia: una sola rama por plan maestro

### Objetivo

Corregir la regla de ramas: el plan maestro es un solo plan dividido en subplanes/archivos, por lo que se trabaja en una única rama para todo el plan y no se crean ramas por cada subplan o archivo.

### Archivos involucrados y rama

- Rama consolidada y activa: **`feature/cobertura-empresarial`**, creada desde `7f1976c` con todo el historial de `origin/develop`, auditoría y motor de operaciones del Subplan 02.
- `AGENTS.md`: regla actualizada para una única rama por plan principal; los subplanes y archivos derivados permanecen en la misma rama.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- Se retiraron las ramas temporales `feature/subplan-01-plataforma-seguridad-escala` y `feature/subplan-02-operaciones-controladas-windows` (locales y remotas); su contenido está incluido en `feature/cobertura-empresarial`.
- La rama previa `feature/mcp-diagnostico` se conserva.
- Sin secretos registrados.

## Avance — 2026-12-27 — Fase 2 / Subplan 02: motor de operaciones controladas (bloque 2A)

### Objetivo

Iniciar la Fase 2 del plan maestro: fusionar los cambios de `develop`, crear la rama del Subplan 02 e implementar el primer bloque del motor de operaciones controladas con catálogo declarativo, preflight/dry-run, solicitud, aprobación por otra persona, ejecución con verificación y rollback, auditoría y exposición REST/MCP. Se incluyen las primeras operaciones Windows enumeradas: activar/desactivar regla de firewall y activar/desactivar tarea programada.

### Archivos involucrados y rama

- Integración de `origin/develop` en la rama del Subplan 01 y creación de la rama **`feature/subplan-02-operaciones-controladas-windows`** desde el resultado fusionado.
- `backend/src/operations/catalog.ts` (nuevo): catálogo declarativo (`windows.firewall.rule.set_enabled`, `windows.scheduled_task.set_enabled`) con esquema Zod, riesgo, permiso, aprobación, dry-run y resumen.
- `backend/prisma/schema.prisma` y `backend/prisma/migrations/20261227010000_operation_requests/migration.sql`: modelo/enum `OperationRequest`/`OperationStatus`.
- `backend/src/types/domain.ts` e `backend/src/interfaces/infrastructure-repository.ts`: DTO y contrato de persistencia de operaciones.
- `backend/src/models/prisma-infrastructure-repository.ts`: creación, listado, consulta, decisión atómica y cierre de operaciones.
- `backend/src/connectors/winrm-connector.ts` e `backend/src/interfaces/server-connector.ts`: modos WinRM estructurados para consultar/cambiar regla de firewall y tarea programada, con validación de nombres/rutas.
- `backend/src/services/infrastructure-service.ts`: `listOperationCatalog`, `listOperations`, `getOperation`, `requestOperation`, `approveOperation`, `rejectOperation` y ejecución con verificación/rollback.
- `backend/src/controllers/operations-controller.ts` (nuevo), `backend/src/controllers/index.ts`, `backend/src/app.ts`: REST `/api/operations/catalog`, `/api/operations`, `/api/operations/:id`, `/approve`, `/reject`.
- `backend/src/controllers/mcp-controller.ts`: herramientas MCP `operations.catalog`, `operations.list`, `operations.request`.
- `backend/test/operations.test.mjs` (nuevo): catálogo, validación, alcance, auto-aprobación bloqueada, aprobación, ejecución verificada, rechazo, rollback y normalización WinRM.
- `docs/planes/PLAN_SUB_02_OPERACIONES_CONTROLADAS_WINDOWS.md` y `docs/planes/PLAN_MAESTRO_COBERTURA_EMPRESARIAL.md`: estado actualizado.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `README.md`, `docs/reglas/REGLAS_DESARROLLO.md` y `docs/registros/CONTEXTO.md`: documentación.

### Resultado y validación

- `pnpm lint`: sin errores.
- `pnpm --filter @infraops/backend build`: correcto (incluye `prisma generate`).
- `node --test backend/test/operations.test.mjs`: 2 aprobadas, 0 fallidas.
- La UI del panel para aprobar operaciones controladas queda pendiente para el siguiente bloque; por ahora las aprobaciones se realizan por REST con sesión y `actions:approve`. Sin secretos registrados.

## Avance — 2026-12-27 — Rama propia para el Subplan 01 y regla de rama por plan

### Objetivo

Crear y activar una rama Git dedicada para continuar el resto del Subplan 01 y dejar constancia en las reglas del proyecto de que cada cambio de plan/subplan debe hacerse en su propia rama.

### Archivos involucrados y rama

- Rama creada y activa: `feature/subplan-01-plataforma-seguridad-escala`, partiendo de `2e06d49` (incluye el bloque 1A de auditoría tamper-evident y exportación). La rama anterior `feature/mcp-diagnostico` conserva el historial previo y el commit de auditoría ya publicado.
- `AGENTS.md`: regla para crear o cambiar de rama al iniciar o cambiar de plan, sin mezclar planes distintos y registrando la rama en `CONTEXTO.md`.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `git branch --show-current` → `feature/subplan-01-plataforma-seguridad-escala`.
- Rama publicada en `origin` con seguimiento local (`-u`).
- Sin secretos registrados.

## Avance — 2026-12-27 — Plan maestro / Subplan 01: auditoría tamper-evident y exportación

### Objetivo

Iniciar la ejecución del plan maestro por la Fase 1 (Subplan 01) con el primer bloque de plataforma confiable: cadena de hashes en la auditoría, verificación de integridad y exportación de evidencia en JSONL/CSV para analistas/exportadores, con permiso `audit:read` y auditoría de la propia exportación.

### Archivos involucrados

- `backend/prisma/schema.prisma` y `backend/prisma/migrations/20261227000000_audit_chain/migration.sql`: campos `chain_index` (único), `previous_hash` y `hash` en `audit_events` para la cadena tamper-evident.
- `backend/src/audit-integrity.ts` (nuevo): canonicalización JSON estable, cálculo SHA-256 del eslabón, hash génesis y verificación de cadena (detecta alteración, enlace roto y salto de secuencia).
- `backend/src/models/prisma-infrastructure-repository.ts`: `addAudit` escribe la cadena bajo transacción con bloqueo de auditoría (`pg_advisory_xact_lock`); `listAudit` expone metadatos de cadena y `listAuditForExport` devuelve eventos ordenados para exportar.
- `backend/src/interfaces/infrastructure-repository.ts`: `AuditEntry` ampliado con metadatos de cadena y método opcional `listAuditForExport`.
- `backend/src/services/infrastructure-service.ts`: `exportAudit` (filtros, límite, auditoría `audit.exported`) y `verifyAudit` (verificación y `audit.chain.verified`).
- `backend/src/controllers/audit-controller.ts` (nuevo), `backend/src/controllers/index.ts` y `backend/src/app.ts`: `GET /api/audit/export` (JSONL/CSV) y `GET /api/audit/verify`, autenticados con permiso `audit:read`, rate limit y `no-store`.
- `backend/test/audit-chain.test.mjs` (nuevo): pruebas de cadena válida, alteración de detalles, enlace roto, salto de secuencia, exportación JSONL/CSV, verificación, validación y permisos.
- `docs/planes/PLAN_SUB_01_PLATAFORMA_SEGURIDAD_ESCALA.md` y `docs/planes/PLAN_MAESTRO_COBERTURA_EMPRESARIAL.md`: estado inicial de ejecución de la Fase 1.
- `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md` y `docs/registros/CONTEXTO.md`: documentación de la cadena y endpoints.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- `pnpm lint`: sin errores.
- `node --test backend/test/audit-chain.test.mjs`: 2 aprobadas, 0 fallidas.
- Los eventos previos a la migración quedan sin cadena (legado) y la cadena nueva comienza en el índice 1; la verificación cubre los eventos encadenados. Sin secretos registrados.

## Avance — 2026-12-26 — Evitar salto por cambio de altura de contenido y suavizar indicadores

### Objetivo

Eliminar el salto visual al cambiar pestañas de Configuración cuando las páginas tienen distinta altura y evitar que el indicador se mueva junto con el contenido; hacer que el indicador deslizante siga siendo suave y uniforme sin importar la distancia.

### Archivos involucrados

- `frontend/src/styles.css`: `scrollbar-gutter: stable` en `html` para que la aparición/desaparición de scrollbar no desplace el ancho de la página al cambiar de pestaña.
- `frontend/src/templates/DashboardLayout.tsx`: la transición global de contenido usa solo opacidad (sin desplazamiento vertical) y se omite en `/configuracion/*`; las pestañas permanecen inmóviles mientras `SettingsRoute` anima solo el contenido inferior.
- `frontend/src/routes/settings.tsx`: contenedor del `Outlet` con altura mínima y entrada suave (`opacity` + `y` pequeño) keyed por ruta; la barra de pestañas queda fuera de esa animación.
- `frontend/src/motion.ts`: duración de pastilla deslizante `0.38 s`.
- `docs/planes/PLAN_MEJORA_INTERFAZ_ANIMACIONES.md`: nota del ajuste.

### Resultado y validación

- `pnpm lint`: sin errores.
- `pnpm build`: correcto.
- `frontend/test/ui-standards.test.mjs`: 2 aprobadas, 0 fallidas.
- Sin secretos registrados.

## Avance — 2026-12-26 — Indicadores deslizantes por medición y scroll estable del modal

### Objetivo

Corregir el salto de las pestañas de Configuración y del menú lateral reemplazando `layoutId` por un indicador único medido que se desplaza y estira suavemente; normalizar la duración sin importar la distancia; y hacer que el cuerpo del modal de servidor tenga scroll interno real con el pie fijo.

### Archivos involucrados

- `frontend/src/hooks/useSlidingIndicator.ts` (nuevo): mide pestaña/ítem activo y contenedor con `ResizeObserver`, devuelve posición y tamaño del indicador.
- `frontend/src/atoms/SlidingIndicator.tsx` (nuevo): indicador absoluto animado con `motion` (`x`, `y`, `width`, `height`, opacidad).
- `frontend/src/motion.ts`: `slidingTransition` con duración fija de `0.34 s`.
- `frontend/src/routes/settings.tsx`: pestañas de Configuración con indicador medido que se estira y sigue la pestaña activa.
- `frontend/src/templates/DashboardLayout.tsx`: `SidebarNav` con indicador medido para el menú lateral; transición de contenido mantenida.
- `frontend/src/organisms/ServerFormModal.tsx` y `CloudConnectionForm.tsx`: contenedor de scroll separado del `fieldset`, `scrollbar-gutter:stable`, pie/encabezado fijos y cuerpo desplazable.
- `frontend/test/ui-standards.test.mjs`: comprueba indicadores medidos y scroll del modal.
- `docs/planes/PLAN_MEJORA_INTERFAZ_ANIMACIONES.md`: ajuste posterior registrado.

### Resultado y validación

- `pnpm lint`: sin errores.
- `pnpm build`: correcto.
- `pnpm test` (con `OPENSSL_BIN`): 68 pruebas, 64 aprobadas, 0 fallidas y 4 omitidas por diseño.
- Sin secretos registrados.

## Avance — 2026-12-26 — Ajuste de modal SSH, indicadores deslizantes y transiciones de página

### Objetivo

Corregir el formulario de servidor para que todos los campos SSH sean visibles sin redimensionar la llave; hacer que el indicador activo de las pestañas de Configuración y del menú lateral se desplace con `layoutId`; y suavizar la navegación/carga de páginas con `motion`.

### Archivos involucrados

- `frontend/src/organisms/ServerFormModal.tsx`: distribución compacta en dos columnas; contraseña/passphrase en la misma fila; llave privada con altura reducida; huella y etiquetas visibles; scroll interno conservado.
- `frontend/src/routes/settings.tsx`: indicador deslizante `layoutId="settings-active-tab"` en pestañas de Configuración.
- `frontend/src/templates/DashboardLayout.tsx`: indicador deslizante por ámbito en menú lateral (`layoutId`), animación de contenido al cambiar de ruta con `useAnimationControls` y `useReducedMotion`.
- `frontend/src/molecules/QueryPage.tsx`: transición `AnimatePresence` entre carga, error y datos.
- `frontend/test/ui-standards.test.mjs`: comprueba indicadores `layoutId` y transición de contenido.
- `docs/planes/PLAN_MEJORA_INTERFAZ_ANIMACIONES.md`: nota de ajuste posterior.

### Resultado y validación

- `pnpm lint`: sin errores.
- `pnpm build`: correcto.
- `pnpm test` (con `OPENSSL_BIN`): 68 pruebas, 64 aprobadas, 0 fallidas y 4 omitidas por diseño.
- Sin secretos registrados.

## Avance — 2026-12-26 — Implementación de mejora de interfaz, alertas y animaciones

### Objetivo

Ejecutar el plan `PLAN_MEJORA_INTERFAZ_ANIMACIONES.md`: corregir el formulario de servidor Linux, reemplazar alertas nativas por diálogos y toasts accesibles, unificar navegación de retorno, mejorar responsive/estados de carga y añadir animaciones con `motion`.

### Archivos involucrados

- `frontend/package.json` y `pnpm-lock.yaml`: dependencias `@radix-ui/react-dialog`, `@radix-ui/react-alert-dialog` y `sonner`.
- `frontend/src/providers/FeedbackProvider.tsx`: proveedor global de confirmaciones (`AlertDialog`), formularios de entrada (`Dialog`) y notificaciones (`Toaster`); hook `useFeedback`.
- `frontend/src/main.tsx`: `MotionConfig reducedMotion="user"` y `FeedbackProvider` en la raíz.
- `frontend/src/motion.ts`: tokens/variantes de movimiento (`modalMotion`, `overlayMotion`, `pageMotion`, `listItemMotion`).
- `frontend/src/organisms/ServerFormModal.tsx` y `CloudConnectionForm.tsx`: layout flex con `min-h-0`, scroll interno estable, footer fijo, campos SSH agrupados y animados, `resize-y` acotado.
- `frontend/src/hooks/useInventory.ts`, `useMcpAccess.ts`, `useCloudInventory.ts`, `useCloudApprovals.ts`, `useApprovals.ts`: reemplazo de `window.confirm`/`window.prompt` por `useFeedback` con confirmaciones/prompts propios y estados de envío.
- `frontend/src/routes/settings.tsx` y `pages/Dashboard.tsx`: feedback global real para Configuración, toasts centralizados y `SettingsRoute` estable.
- `frontend/src/atoms/BackButton.tsx`, `Skeleton.tsx`, `atoms/index.ts`: navegación de retorno, esqueleto de carga y exportaciones.
- `frontend/src/molecules/Headings.tsx`, `QueryPage.tsx`: animación de encabezados, soporte de retorno y skeleton de carga.
- `frontend/src/templates/DashboardLayout.tsx`: navegación móvil con drawer animado, overlay, Escape y cierre al cambiar de ruta.
- `frontend/src/pages/ServerDetailsPage.tsx`, `CloudPage.tsx`, `FileRootsPage.tsx`, `PermissionsPage.tsx`, `RolePermissionsPage.tsx`: botones/encabezados de retorno consistentes, skeletons y animación de tarjetas.
- `frontend/src/organisms/FileRootCard.tsx`: confirmación propia al restablecer raíces.
- `frontend/src/ui.ts`, `atoms/Input.tsx`, `Select.tsx`, `TextArea.tsx`: foco visible/transiciones consistentes.
- `frontend/test/ui-standards.test.mjs` (nuevo): comprueba ausencia de diálogos nativos y presencia de base de movimiento/feedback/layout estable.
- `docs/planes/PLAN_MEJORA_INTERFAZ_ANIMACIONES.md`: estado actualizado.

### Resultado y validación

- `pnpm lint`: sin errores.
- `pnpm build`: correcto (backend y frontend).
- `pnpm test` (con `OPENSSL_BIN`): 68 pruebas, 64 aprobadas, 0 fallidas y 4 omitidas por diseño.
- Sin `window.alert`, `window.confirm` ni `window.prompt` en `frontend/src`.
- Revisión visual manual en navegador pendiente de confirmación del usuario. Sin secretos registrados.

## Avance — 2026-12-26 — Plan de mejora de interfaz, alertas y animaciones por partes

### Objetivo

Crear un plan ejecutable por partes para mejorar toda la interfaz del panel, corregir el defecto del formulario de servidor Linux (campos de passphrase y huella SSH ocultos hasta redimensionar el textarea de llave), reemplazar `window.confirm`/`window.prompt` por diálogos y notificaciones con librería accesible, estandarizar navegación/retorno, añadir estados de carga/error y aplicar animaciones suaves con `motion`.

### Archivos involucrados

- `docs/planes/PLAN_MEJORA_INTERFAZ_ANIMACIONES.md` (nuevo): diagnóstico concreto del código actual, decisiones de librerías (Radix UI AlertDialog/Dialog + Sonner sobre `motion` existente), siete partes de ejecución (0–6), archivos previsibles, criterios de aceptación, pruebas y riesgos.
- `docs/planes/PLAN_SUB_07_EXPERIENCIA_PANEL_INTEGRACIONES_DISENO.md`: referencia al plan de ejecución detallado.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- Plan dividido en partes secuenciales con validación entre cada una; no se modificó código de frontend en esta tarea.
- Hallazgos verificados en el código: 6 usos de `window.confirm`/`window.prompt` en hooks, `motion` solo aplicado al toast del panel, diálogo nativo con área desplazable sin `min-h-0` en `ServerFormModal` y botones de retorno inconsistentes.
- Sin secretos registrados.

## Avance — 2026-12-26 — Plan maestro de cobertura empresarial y limpieza de planes obsoletos

### Objetivo

Incorporar al repositorio el plan maestro y sus ocho subplanes de cobertura empresarial (plataforma/seguridad, operaciones Windows, Linux, observabilidad/analítica, red/almacenamiento/respaldo/PKI, nube/virtualización/contenedores, experiencia/diseño e identidad/AD al final), y retirar los planes anteriores ya completados o reemplazados para dejar una única hoja de ruta vigente.

### Archivos involucrados

- `docs/planes/PLAN_MAESTRO_COBERTURA_EMPRESARIAL.md` (nuevo, movido desde el directorio de planificación): visión, principios, línea base actual, personas, orden de fases, arquitectura objetivo, estándares de aceptación y riesgos.
- `docs/planes/PLAN_SUB_01_PLATAFORMA_SEGURIDAD_ESCALA.md` … `docs/planes/PLAN_SUB_08_IDENTIDAD_DIRECTORIO_AD.md` (nuevos): subplanes detallados en orden de ejecución, con AD/identidad como última fase.
- Planes retirados de `docs/planes/`: `PLAN_ADMINISTRACION_MCP.md`, `PLAN_BUENAS_PRACTICAS_ESTRUCTURA.md`, `PLAN_DASHBOARD.md`, `PLAN_DISENO_FRONTEND.md`, `PLAN_GIT.md`, `PLAN_INSTALADOR_CERTIFICADOS.md`, `PLAN_MCP_DISPONIBILIDAD.md`, `PLAN_MCP_OPERACIONES_INFRAESTRUCTURA.md`, `PLAN_REFACTOR_FRONTEND.md`, `PLAN_TERMINAL_WEB.md`, `PLAN_TIPOGRAFIA_FRONTEND.md` y `PLAN_UI_MODULAR.md`; su historial permanece en este registro.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `docs/planes` contiene únicamente el plan maestro y sus ocho subplanes vigentes.
- Las referencias internas del plan maestro apuntan a los nombres `PLAN_SUB_*.md` existentes.
- El directorio temporal de planificación de OpenCode quedó sin copias duplicadas.
- Sin secretos registrados.

## Avance — 2026-12-26 — Configuración de raíces permitidas (`fileRoots`) desde la vista

### Objetivo

Permitir que un administrador configure las raíces permitidas de archivos por servidor desde **Configuración → Carpetas permitidas**, sin reenviar credenciales, con validación por sistema operativo, alcance, auditoría y sin exponer rutas fuera de la allowlist.

### Archivos involucrados

- `backend/src/services/infrastructure-service.ts`: métodos `listFileRootSettings` y `updateServerFileRoots`; vista de raíces configuradas/efectivas/predeterminadas, validación reutilizada (`normalizeFileRoots`), actualización sin alterar credenciales y auditoría `server.file_roots.updated` (sin secretos).
- `backend/src/controllers/settings-controller.ts`: `GET /api/settings/file-roots` y `PUT /api/settings/file-roots/:serverId` con permiso `servers:write`, validación Zod y rate limit.
- `backend/src/app.ts`: inyección de `InfrastructureService` en el controlador de configuración.
- `frontend/src/validation.ts`: `parseFileRootsText` para validar y normalizar rutas Windows/Linux en el cliente.
- `frontend/src/hooks/useFileRoots.ts` y `frontend/src/hooks/index.ts`: carga con cancelación, estado de guardado por servidor y actualización de raíces.
- `frontend/src/organisms/FileRootCard.tsx` y `frontend/src/organisms/index.ts`: tarjeta por servidor con rutas efectivas, editor, guardar y restablecer predeterminadas.
- `frontend/src/pages/FileRootsPage.tsx` y `frontend/src/pages/index.ts`: página de configuración con permisos `settings:manage` y `servers:write`.
- `frontend/src/routes/settings.tsx` y `frontend/src/routes/Router.tsx`: pestaña **Carpetas permitidas** y ruta `/configuracion/archivos`, más el fallback SPA existente `/configuracion/:section`.
- `backend/test/settings-file-roots.test.mjs` (nuevo): listado, normalización, credenciales intactas, auditoría, validación de rutas Windows/Linux, permisos y alcance.
- Documentación: `README.md`, `docs/guias/MANUAL_USUARIO.md`, `docs/guias/GUIA_MCP_OPERACIONES.md`, `docs/reglas/REGLAS_DESARROLLO.md` y este registro.

### Resultado y validación

- `pnpm build`: correcto en contratos, backend y frontend.
- `pnpm lint`: sin errores.
- `pnpm test` (con `OPENSSL_BIN`): 66 pruebas, 62 aprobadas, 0 fallidas y 4 omitidas por diseño; incluye las 4 pruebas nuevas de `backend/test/settings-file-roots.test.mjs`.
- Pruebas dirigidas `backend/test/settings-file-roots.test.mjs`: 4 aprobadas; `frontend/test/dev-proxy.test.mjs`: 1 aprobada.
- `git diff --check`: solo avisos esperados de conversión LF/CRLF en Windows.
- La vista permite dejar la lista vacía para volver a las raíces predeterminadas del SO; los cambios quedan auditados. El plan de animaciones y diseño visual queda pendiente para una tarea posterior. Sin secretos registrados.

## Avance — 2026-12-26 — Fix WinRM `spawn ENAMETOOLONG` tras añadir diagnósticos

### Objetivo

Corregir el fallo de todas las operaciones WinRM (`health`, `services`, diagnósticos) en Windows Server después de ampliar el script PowerShell del conector: `spawn ENAMETOOLONG` al superar el límite de línea de comandos de Windows.

### Causa

El script PowerShell embebido en `winrm-connector.ts` creció hasta 25,662 caracteres; al codificarlo en UTF-16LE/Base64 para `-EncodedCommand` ocupaba 68,432 caracteres, por encima del máximo de Windows (~32,767). El proceso Node fallaba al lanzar PowerShell antes de conectar por WinRM.

### Archivos involucrados

- `backend/src/connectors/winrm-connector.ts`: se eliminó `-EncodedCommand`; el script se escribe con BOM UTF-8 en un archivo temporal exclusivo (`infraops-winrm-*/winrm.ps1`) y se ejecuta con `-File` (con `-ExecutionPolicy Bypass` en Windows). El temporal se elimina al cerrar/fallar y se propaga el error de creación.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `pnpm --filter @infraops/backend build`: correcto.
- Pruebas dirigidas `diagnostics.test.mjs` y `mcp-diagnostics.test.mjs`: 7 aprobadas, 0 fallidas.
- Prueba manual del conector compilado contra un host local sin WinRM: el proceso lanza PowerShell y devuelve error de conexión remota (ya no `ENAMETOOLONG`), sin dejar directorios temporales.
- Sin secretos registrados.

## Avance — 2026-12-26 — Plan operaciones MCP: Fase 6 (documentación y validación final)

### Objetivo

Cerrar el plan con la guía de operaciones MCP actualizada a 5A–5C (archivos/compartidos, logs/auditoría e inventario), enlazarla desde la documentación principal y registrar la validación final.

### Archivos involucrados

- `docs/guias/GUIA_MCP_OPERACIONES.md` (nuevo): catálogo completo de las 42 herramientas MCP agrupadas por inventario/servicios, diagnóstico, archivos/permisos/compartidos, logs/auditoría, inventario de cumplimiento, nube y resumen; tabla de permisos, casos de uso, allowlists `fileRoots`, límites, aprobaciones, diferencias Linux/Windows, errores frecuentes y verificación rápida.
- `README.md` y `docs/guias/MANUAL_USUARIO.md`: enlace a la guía de operaciones MCP.
- `docs/planes/PLAN_MCP_OPERACIONES_INFRAESTRUCTURA.md`: estado **completado**, Fase 6 detallada (5A–5C) y pendientes de validación marcados.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `pnpm lint`: sin errores.
- `pnpm typecheck`: correcto en contracts, backend y frontend.
- `pnpm db:validate`: esquema válido.
- `pnpm test` (con OpenSSL de Git en `OPENSSL_BIN`): 62 pruebas, 58 aprobadas, 0 fallidas y 4 omitidas por diseño.
- Enlaces relativos de la guía nueva y documentos enlazados: sin destinos rotos. Sin secretos registrados.
- Plan `PLAN_MCP_OPERACIONES_INFRAESTRUCTURA.md` cerrado (Fases 1–6 completadas).

## Avance — 2026-12-26 — Plan operaciones MCP: Fase 5 (archivos/compartidos, logs/auditoría e inventario)

### Objetivo

Implementar la ampliación de la Fase 5 propuesta tras la investigación: 5A archivos, permisos y carpetas compartidas con allowlist y aprobaciones; 5B búsqueda de logs y auditoría por MCP; 5C inventario de seguridad/cumplimiento y resumen consolidado.

### Archivos involucrados

- `contracts/src/index.ts`: permisos `servers:files:read`, `servers:files:write`, `servers:shares:manage` y `servers:inventory:read` (Root/Admin/Operador según perfil), tipo `FileChangeRequest`, `fileRoots` en `PublicServer` y campos opcionales en `ServiceInfo`.
- `backend/prisma/schema.prisma` y `backend/prisma/migrations/20261226010000_file_changes/migration.sql`: columna `servers.file_roots` y tabla/enums `file_change_requests`.
- `backend/src/interfaces/server-connector.ts` e `backend/src/interfaces/index.ts`: tipos de archivos, logs, inventario y cambios; interfaces `ServerFilesConnector` y `ServerInventoryConnector`; `tailLog` con `level`/`since`, `searchLogs` y `logSources` en `ServerDiagnosticsConnector`.
- `backend/src/connectors/diagnostic-parsers.ts` y `backend/src/connectors/operations-parsers.ts`: parsers, normalizadores y validaciones de archivos, logs, inventario, allowlists y límites.
- `backend/src/connectors/ssh-connector.ts` y `backend/src/connectors/winrm-connector.ts`: implementación SSH (SFTP/SSH) y WinRM (PowerShell 5.1) de archivos, permisos, recursos compartidos, logs y las ocho consultas de inventario; `services.list` ampliado.
- `backend/src/services/infrastructure-service.ts`: allowlist `fileRoots` por servidor (con valores por defecto), resolución de rutas sin `..`, bloqueo de archivos sensibles, validación OS-specific, auditoría `server.files.*`, `server.inventory.*`, `file.change.*`, `audit.searched`; métodos de lectura, solicitud, aprobación y ejecución de cambios de archivos, `searchLogs`, `logSources`, `searchAudit` y `overview`.
- `backend/src/controllers/mcp-controller.ts`: herramientas `servers.list_directory`, `servers.read_text`, `servers.search_files`, `servers.get_permissions`, `servers.list_shares`, `servers.create_folder`, `servers.create_shared_folder`, `servers.set_permissions`, `servers.search_logs`, `servers.log_sources`, `servers.list_certificates`, `servers.list_packages`, `servers.pending_updates`, `servers.list_firewall_rules`, `servers.list_scheduled_tasks`, `servers.reboot_required`, `servers.time_sync`, `servers.list_connections`, `audit.search` e `infra.overview`; `servers.disk_usage` acepta `path`.
- `backend/src/interfaces/infrastructure-repository.ts`, `backend/src/models/prisma-infrastructure-repository.ts`: persistencia y filtros de `file_change_requests`, `fileRoots`, consultas de auditoría con filtros y `ServerStorageInput`.
- `backend/src/graphql/schema.ts`, `backend/src/controllers/graphql-controller.ts`: `FileChangeRequest`, `fileChanges`, `decideFileChange`, `Server.fileRoots` y `ServerInput.fileRoots`.
- Frontend: `frontend/src/hooks/useApprovals.ts`, `frontend/src/pages/DashboardPages.tsx`, `frontend/src/routes/panel.tsx`: consulta de cambios de archivos y sección **Archivos y permisos** con aprobación/rechazo en **Aprobaciones**.
- Pruebas: `backend/test/mcp-files-inventory.test.mjs` (nuevo), `backend/test/operations.test.mjs` (nuevo), `backend/test/mcp-diagnostics.test.mjs` (herramientas registradas), `backend/test/diagnostics.test.mjs` (ajuste de comando citado).
- Documentación: `README.md`, `docs/guias/MANUAL_USUARIO.md`, `docs/guias/GUIA_PERMISOS.md`, `docs/planes/PLAN_MCP_OPERACIONES_INFRAESTRUCTURA.md`, `docs/reglas/REGLAS_DESARROLLO.md` y este registro.

### Resultado y validación

- `pnpm lint`: sin errores.
- `pnpm typecheck` y `pnpm build`: correctos en contracts, backend y frontend.
- Script PowerShell validado con el parser de `powershell.exe`: `SYNTAX_OK` (4694 tokens).
- `pnpm test` (con OpenSSL de Git en `OPENSSL_BIN`): 62 pruebas, 58 aprobadas, 0 fallidas y 4 omitidas por diseño.
- Requiere aplicar la migración `20261226010000_file_changes` (`pnpm db:deploy`) antes de usar la nueva versión. Sin secretos registrados.

## Avance — 2026-12-26 — Plan operaciones MCP: Fase 4 (herramientas MCP de diagnóstico)

### Objetivo

Exponer las operaciones de diagnóstico de solo lectura como herramientas MCP con permiso y alcance, validación, auditoría y pruebas, incluyendo `servers.tail_log` con orígenes permitidos.

### Archivos involucrados

- `contracts/src/index.ts`: nuevo permiso `servers:diagnostics:read` en `allPermissions` y en los valores por defecto de Admin y Operador (Root lo hereda de `*`; Lector no lo trae por defecto y puede recibirlo por excepción).
- `backend/src/interfaces/server-connector.ts` e `backend/src/interfaces/index.ts`: tipos `LogTailQuery`/`LogTail`, allowlist inicial de archivos de log y registros de eventos de Windows, y `tailLog` en `ServerDiagnosticsConnector`.
- `backend/src/connectors/diagnostic-parsers.ts`: normalización de log, allowlist y validación de líneas (`1..200`, 50 por defecto).
- `backend/src/connectors/ssh-connector.ts` y `backend/src/connectors/winrm-connector.ts`: `tailLog` en Linux (`journalctl -u` o `tail` sobre archivo permitido) y Windows (`Get-WinEvent` sobre `Application`, `System` o `Security`).
- `backend/src/services/infrastructure-service.ts`: métodos de diagnóstico con permiso `servers:diagnostics:read`, alcance, validación Zod de parámetros y auditoría `server.diagnostic.operation`, `server.diagnostic.denied` y `server.diagnostic.failed` (sin salida ni credenciales); `findPort`, `listProcesses` y `tailLog` registran solo metadatos acotados.
- `backend/src/controllers/mcp-controller.ts`: herramientas `servers.system_info`, `servers.listening_ports`, `servers.find_port`, `servers.list_processes`, `servers.disk_usage`, `servers.tail_log`, `servers.list_system_users` y `servers.network_info`.
- `backend/test/mcp-diagnostics.test.mjs` (nuevo): contratos, permisos, alcance, validación, auditoría, sanitización de errores y registro/llamada de herramientas MCP; `backend/test/diagnostics.test.mjs` ampliado con `tailLog` SSH y WinRM.
- Documentación: `README.md`, `docs/guias/MANUAL_USUARIO.md`, `docs/guias/GUIA_PERMISOS.md`, `docs/planes/PLAN_MCP_OPERACIONES_INFRAESTRUCTURA.md`, `docs/reglas/REGLAS_DESARROLLO.md` y este registro.

### Resultado y validación

- `pnpm lint`: sin errores.
- `pnpm typecheck`: correcto en contracts, backend y frontend.
- Script PowerShell validado con el parser de `powershell.exe`: `SYNTAX_OK`.
- `pnpm test` (con OpenSSL de Git en `OPENSSL_BIN`): 53 pruebas, 49 aprobadas, 0 fallidas y 4 omitidas por diseño; incluye las 5 pruebas nuevas de `backend/test/mcp-diagnostics.test.mjs` y las pruebas ampliadas de `backend/test/diagnostics.test.mjs`.
- Fase 4 completada. Pendientes del plan: Fase 5 (explorador de archivos y carpetas compartidas con allowlists por servidor y aprobaciones) y Fase 6 (guía de operaciones MCP y validación final). Sin secretos registrados.

## Avance — 2026-12-26 — Plan operaciones MCP: Fase 3 (conectores de diagnóstico)

### Objetivo

Ampliar los conectores SSH y WinRM con operaciones enumeradas de solo lectura para diagnosticar el sistema (información general, puertos en escucha, proceso por puerto, procesos, discos, usuarios/grupos y red), con límites, validación de parámetros y pruebas con fixtures, sin exponer aún herramientas MCP ni permisos nuevos (eso corresponde a la Fase 4).

### Archivos involucrados

- `backend/src/interfaces/server-connector.ts` e `backend/src/interfaces/index.ts`: nuevos tipos (`SystemInfo`, `ListeningPort`, `PortProcessInfo`, `ProcessInfo`, `ProcessQuery`, `DiskUsageEntry`, `SystemAccounts`, `NetworkInfo`) e interfaz `ServerDiagnosticsConnector`.
- `backend/src/connectors/diagnostic-parsers.ts` (nuevo): parsers de salidas Linux (secciones `--INFRAOPS-*--`, puertos, procesos, discos, usuarios y red), normalizadores de respuestas WinRM y validación de puerto/consulta de procesos; límites de 200 elementos/100 discos y 25 procesos por defecto (máximo 100).
- `backend/src/connectors/ssh-connector.ts`: `SshConnector` implementa `ServerDiagnosticsConnector` con comandos fijos; `processByPort` valida el puerto y consulta `ss`, `ps` y `readlink /proc/<pid>/cwd`; el filtro de procesos se aplica en Node.
- `backend/src/connectors/winrm-connector.ts`: nuevos modos del script PowerShell (5.1 compatible) para las siete operaciones, tope de salida de 256 KiB en `runPowerShell` y constructor con runner inyectable para pruebas; se conservan las operaciones existentes.
- `backend/test/diagnostics.test.mjs` (nuevo): fixture SSH real con `ssh2` y fixture WinRM por runner inyectado para las siete operaciones, validación de parámetros y no inyección de filtros.
- Documentación: `docs/reglas/REGLAS_DESARROLLO.md` (fila de reutilización), `docs/planes/PLAN_MCP_OPERACIONES_INFRAESTRUCTURA.md` (estado y validación de Fase 3) y este registro.

### Resultado y validación

- `pnpm lint`: sin errores.
- `pnpm typecheck`: correcto en contracts, backend y frontend.
- Script PowerShell validado sintácticamente con el parser de `powershell.exe`: `SYNTAX_OK`.
- `pnpm test` (con OpenSSL de Git en `OPENSSL_BIN`): 48 pruebas, 44 aprobadas, 0 fallidas y 4 omitidas por diseño; incluye las 2 pruebas nuevas de `backend/test/diagnostics.test.mjs`.
- Fase 3 completada. Pendientes del plan: Fase 4 (herramientas MCP de diagnóstico y permiso `servers:diagnostics:read`), Fase 5 (archivos/carpetas compartidas) y Fase 6 (documentación y validación de las nuevas herramientas). Sin secretos registrados.

## Avance — 2026-12-26 — Guía de permisos

### Objetivo

Crear una guía de usuario y administración que explique los roles, los permisos disponibles, las excepciones por rol y por usuario, el alcance, las protecciones y la resolución de permisos efectivos.

### Archivos involucrados

- `docs/guias/GUIA_PERMISOS.md` (nuevo): modelo de resolución `usuario → rol → defecto`, regla derivada de `servers:read`, tabla de los 20 permisos con valores por defecto, permisos por pantalla, alcance, gestión en el panel, protecciones y auditoría, ejemplos y problemas frecuentes.
- `README.md` y `docs/guias/MANUAL_USUARIO.md`: enlaces a la nueva guía.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- Guía redactada a partir del código vigente (`contracts/src/index.ts`, `authorization-service.ts`, `settings-controller.ts`, `Router.tsx`, `RolePermissionsPage.tsx` y `PermissionsPage.tsx`); sin cambios de código.
- `git diff --check`: sin errores de whitespace.
- Sin secretos registrados.

## Avance — 2026-12-26 — Plan operaciones MCP: Fases 1–2 (permisos por rol y por usuario)

### Objetivo

Implementar permisos editables en dos niveles (rol y usuario) con resolución `usuario → rol → defecto` y las páginas del panel para gestionarlos.

### Archivos involucrados

- `contracts/src/index.ts`: `allPermissions`, `criticalPermissions`, `defaultRolePermissions`, `defaultPermissionFor`, `hasPermission(role, overrides, permission, roleOverrides)`; `PublicUser.rolePermissions`; `safeReturnPath` con `/configuracion/roles`.
- `backend/prisma/schema.prisma` + migración `20261226000000_role_permissions`: tabla `role_permissions` (role UserRole PK, overrides JSONB, updated_at).
- `backend/src/interfaces/infrastructure-repository.ts` y `backend/src/models/prisma-infrastructure-repository.ts`: `listRolePermissions`, `getRolePermission`, `upsertRolePermission`.
- `backend/src/services/authorization-service.ts`: cache de overrides por rol (`setRolePermissionOverrides`, `replaceRolePermissionOverrides`, `getRolePermissionOverrides`) y `can()` con precedencia usuario→rol→defecto.
- `backend/src/controllers/auth-controller.ts`: `publicUser` incluye `rolePermissions`.
- `backend/src/controllers/settings-controller.ts`: `GET/POST /api/settings/roles` (agregar/quitar por rol, protecciones root/self/críticos, auditoría `role.permission.updated`); `POST /api/settings/permissions` acepta `enabled: null` para restablecer.
- `backend/src/middleware/permission.ts`: corregido `require()` inexistente en ESM (import de `can`).
- `backend/src/middleware/error-handler.ts`: mapea `ValidationError`→400, `AccessError`→403, `MissingEntityError`→404.
- `frontend/src/permissions.ts`: `can()` usa `user.rolePermissions`.
- `frontend/src/pages/RolePermissionsPage.tsx` (nuevo) y `frontend/src/pages/PermissionsPage.tsx` (reescrita: heredado/override/restablecer).
- `frontend/src/routes/settings.tsx` (pestañas Certificados / Roles y permisos / Permisos por usuario) y `Router.tsx` (ruta `roles`).
- Pruebas: `backend/test/role-permissions.test.mjs` y `backend/test/settings-roles.test.mjs`.
- Documentación: `PLAN_MCP_OPERACIONES_INFRAESTRUCTURA.md`, este registro.

### Resultado y validación

- `pnpm lint`: sin errores. `pnpm test`: 46 pruebas (42 aprobadas, 0 fallidas, 4 omitidas por diseño).
- Endpoints exigen `permissions:manage`; roles sin permiso reciben 403; cambios auditados.
- Fase 1 y 2 completadas; siguientes: conectores de diagnóstico y herramientas MCP.

## Avance — 2026-12-26 — Cierre de la fase del instalador y arranque del plan de operaciones MCP

### Objetivo

Cerrar la validación del instalador (Linux y Windows Server) y pasar al plan `PLAN_MCP_OPERACIONES_INFRAESTRUCTURA.md`.

### Archivos involucrados

- `docs/planes/PLAN_INSTALADOR_CERTIFICADOS.md`: marcado cerrado; Windows Server 2022 validado; pendientes futuros documentados (Debian/global/Win10/11/Docker).
- `docs/guias/GUIA_INSTALACION.md`: checklist actualizado con Windows Server 2022 y nota de servicio del sistema (PM2/nginx) para un plan posterior.
- `docs/planes/PLAN_MCP_OPERACIONES_INFRAESTRUCTURA.md`: siguiente plan a ejecutar (herramientas MCP de infraestructura + permisos por rol y por usuario).

### Resultado

- Fase de instalador cerrada por el usuario (2026-12-26): probado en Ubuntu Server y Windows Server 2022 (modo usuario, PostgreSQL embebido, asistente, HTTPS, login local, WinRM/TLS, MCP desde OpenCode).
- Pendiente futuro: correr como verdadero servicio (PM2/nginx/arranque automático) en un plan posterior.

## Avance — 2026-12-26 — Fix salud WinRM: uptime incompatible con Windows PowerShell 5.1

### Objetivo

Corregir el fallo de "Salud del servidor" en Windows (`Get-CimInstance` funcionaba; fallaba el formateo del uptime).

### Causa

`TimeSpan.ToString('d\d h\h m\m')` lanza `FormatException` en Windows PowerShell 5.1 / .NET Framework (comprobado localmente).

### Archivos involucrados

- `backend/src/connectors/winrm-connector.ts`: uptime calculado con `('{0}d {1}h {2}m' -f $uptime.Days, $uptime.Hours, $uptime.Minutes)`.

### Resultado y validación

- Verificado en PowerShell 5.1: el formato anterior lanzaba `FormatException`; el nuevo produce `0d 2h 14m`.
- `pnpm test`: 33 aprobadas, 0 fallidas, 4 omitidas por diseño.

## Avance — 2026-12-26 — Log de fallos en salud y servicios del servidor

### Objetivo

Registrar en consola el error real cuando falla `serverHealth` o `listServices` (se ocultaba con mensajes genéricos en la UI).

### Archivos involucrados

- `backend/src/services/infrastructure-service.ts`: `serverHealth` y `listServices` registran `Fallo al consultar salud/servicios (<conector>) con <host>: <detalle>` (recortado a 500 caracteres, sin credenciales).

### Resultado y validación

- `pnpm test`: 33 aprobadas, 0 fallidas, 4 omitidas por diseño.

## Avance — 2026-12-26 — WinRM: aceptar respuesta booleana serializada en `checkConnection`

### Objetivo

Corregir `WinRM no confirmó la conexión` cuando PowerShell 5.1 devuelve el booleano serializado (array/objeto/string) en lugar de `true` plano.

### Archivos involucrados

- `backend/src/connectors/winrm-connector.ts`: `isConfirmedTrue` acepta `true`, `"true"`, arrays y `{ value: true }`; si no coincide, el error incluye la respuesta JSON recibida (recortada, sin credenciales) para diagnóstico.

### Resultado y validación

- `pnpm test`: 33 aprobadas, 0 fallidas, 4 omitidas por diseño.

## Avance — 2026-12-26 — Diagnóstico del fallo "Comprobar conexión" WinRM

### Objetivo

Exponer el motivo real del fallo de comprobación de conexión y usar `powershell.exe` por defecto en Windows (antes `pwsh`, ausente en Windows Server).

### Archivos involucrados

- `backend/src/config.ts`: `powershellBin` por defecto `powershell.exe` en `win32`, `pwsh` en otros; `POWERSHELL_BIN` sigue teniendo prioridad.
- `backend/src/services/infrastructure-service.ts`: `checkServerConnection` registra en consola `Fallo al comprobar conexión (<conector>) con <host>: <detalle>` (sin secretos) y mantiene el mensaje genérico en la UI.

### Resultado y validación

- `pnpm test`: 33 aprobadas, 0 fallidas, 4 omitidas por diseño.

## Avance — 2026-12-26 — PostgreSQL embebido reutilizable entre reinicios (fix initdb repetido)

### Objetivo

Evitar que al reiniciar la app con Postgres embebido se ejecute `initdb` otra vez (fallaba con “directory exists but is not empty”), que la contraseña cambiara en cada arranque y que `CREATE DATABASE` fallara si ya existía.

### Archivos involucrados

- `backend/src/runtime/embedded-postgres.ts`: detecta clúster inicializado por `PG_VERSION` y solo ejecuta `initdb` la primera vez; persiste la contraseña en `postgres-password` (0600) y la reutiliza; crea la base `infraops` solo si no existe; mensaje claro si el directorio de datos quedó incompleto.

### Resultado y validación

- Prueba local de reinicio: dos arranques consecutivos de `startEmbeddedPostgres()` con el mismo directorio se conectan (`start #1` y `start #2` con `SELECT 1`), incluyendo `stop()` entre ambos.
- `pnpm test`: 33 aprobadas, 0 fallidas, 4 omitidas por diseño.

## Avance — 2026-12-26 — Windows: evitar chmod de `embedded-postgres` en `Program Files`

### Objetivo

Corregir `EPERM: operation not permitted, chmod ... postgres.exe` al ejecutar InfraOps con un usuario estándar desde `C:\Program Files\InfraOps`.

### Causa

`embedded-postgres` llama `fs.chmod` sobre sus binarios al iniciar; en Windows no es necesario y un usuario estándar no tiene permiso de modificar archivos en Program Files.

### Archivos involucrados

- `installer/package-runtime.js`: tras `pnpm deploy`, parchea `node_modules/embedded-postgres/dist/index.js` añadiendo `process.platform !== "win32"` a la condición del `chmod`; registra si el patrón existe antes de parchear.

### Resultado y validación

- Empaquetado regenerado y parche verificado en `installer/runtime/backend/node_modules/embedded-postgres/dist/index.js` línea 72.
- Alternativa inmediata en instalaciones existentes: `icacls` con Modify solo sobre `backend\node_modules\@embedded-postgres` para el usuario estándar.
- Pendiente: prueba real en Windows Server.

## Avance — 2026-12-26 — Runtime Windows con `node-linker=hoisted` (fix `exit-hook` tras robocopy)

### Objetivo

Evitar que la copia con robocopy rompa las dependencias transitivas de pnpm (junctions `.pnpm`) al instalar en Windows Server.

### Archivos involucrados

- `installer/package-runtime.js`: `pnpm deploy` ahora con `--config.node-linker=hoisted` (dependencias planas sin symlinks/junctions; `exit-hook` en el nivel superior).
- `installer/install.ps1`: copia con robocopy (commit anterior `b0cf182`).

### Resultado y validación

- Runtime hoisted copiado con robocopy a una carpeta temporal y arrancado desde la copia: `GET /api/setup` responde 200 `{"installed":false,...}`.
- `node_modules/.pnpm` vacío, `exit-hook` presente en `backend/node_modules`. Sin secretos registrados.

## Avance — 2026-12-26 — Preparación de instalación para Windows Server

### Objetivo

Dejar listos los instaladores para probar en Windows Server (incluido Server Core) y documentar el procedimiento.

### Archivos involucrados

- `installer/install.ps1`: escribe `infraops.env` en ambos modos (NODE_ENV=development para poder abrir el asistente HTTP antes del certificado, PORT=3000, BIND_HOST=0.0.0.0; `INFRAOPS_RUNTIME_DIR` en global), omite el acceso directo si no hay escritorio (Server Core) y muestra la URL para acceso por LAN.
- `installer/install.sh`: escribe `infraops.env` en ambos modos con `NODE_ENV=development` y `BIND_HOST=0.0.0.0` (antes el modo usuario dependía de variables pasadas a mano y el global fallaba en el primer arranque por `NODE_ENV=production` sin certificado).
- `installer/runtime/` regenerado en Windows con `pnpm deploy` (incluye binarios `embedded-postgres` windows-x64).

### Resultado y validación

- `install.ps1` validado sintácticamente con el parser de PowerShell (0 errores).
- Runtime de Windows contiene `start.bat`, `backend/dist`, `frontend/dist` y dependencias `windows-x64`. Pendiente: prueba real en Windows Server.

## Avance — 2026-12-26 — Prueba Linux superada, Windows pendiente y nuevo plan de herramientas MCP

### Objetivo

Registrar que la instalación en Linux (Ubuntu Server) quedó validada, dejar pendiente Windows (cliente y Windows Server), y planificar la siguiente etapa de capacidades MCP + permisos por rol.

### Archivos involucrados

- `docs/planes/PLAN_INSTALADOR_CERTIFICADOS.md`: estado actualizado, prueba Linux marcada como superada, Windows/Windows Server y Debian pendientes, sección de pruebas de instalación.
- `docs/guias/GUIA_INSTALACION.md`: alcance de Windows Server (PowerShell 5.1+, Server Core sin GUI) y checklist de validación actualizado.
- `docs/planes/PLAN_MCP_OPERACIONES_INFRAESTRUCTURA.md` (nuevo, plan futuro): herramientas MCP de diagnóstico (puertos, procesos, discos, usuarios, logs, red), archivos/carpetas y carpetas compartidas con permisos, y gestión de permisos en **dos niveles**: por rol (matriz editable) y por usuario (override: agregar/quitar/restablecer), con resolución usuario > rol > defecto.

### Resultado

- Linux (Ubuntu Server): prueba de instalación por usuario con base externa, asistente por LAN, HTTPS autofirmado y login local — **superada**.
- Windows 10/11 y **Windows Server** (incluido Server Core): contemplado por diseño, pendiente de prueba real.
- Nuevo plan propuesto para después de cerrar el instalador. Sin secretos registrados.

## Avance — 2026-12-26 — Fase 6: login local habilitado para instalaciones del asistente

### Objetivo

Permitir que el administrador creado en el asistente pueda iniciar sesión con correo y contraseña en la instalación (antes solo aparecía el aviso de OIDC).

### Archivos involucrados

- `backend/src/config.ts`: `localAuthEnabled` se activa automáticamente cuando existe `runtimeConfig.admin` (administrador del asistente); en `production` se exige OIDC solo si no hay administrador local del asistente.
- `backend/src/services/authentication-service.ts`, `backend/src/middleware/authentication.ts`, `backend/src/services/infrastructure-service.ts`: el filtro que rechaza usuarios locales en producción no aplica a instalaciones creadas por el asistente (`config.installed`).
- `frontend/src/pages/Login.tsx`: muestra el formulario local cuando `providers.local` está activo y oculta el aviso de OIDC; textos neutrales (sin “pruebas”).

### Resultado y validación

- `pnpm test`: 33 aprobadas, 0 fallidas, 4 omitidas por diseño.

## Avance — 2026-12-26 — Causa raíz del 500 en `/`: dotfiles en la ruta de instalación por usuario

### Objetivo

Corregir el `500 {"error":"Error interno..."}` al abrir `/` cuando la app está instalada bajo una ruta con un segmento que empieza por punto (p. ej. `~/.local/opt/infraops`).

### Causa

`res.sendFile` usa el paquete `send` con `dotfiles: "ignore"` por defecto; al recibir una ruta absoluta con el segmento `.local`, `send` responde `404 Not Found`, que el manejador convertía en 500.

### Archivos involucrados

- `backend/src/app.ts`: `res.sendFile(index.html, { dotfiles: "allow" }, callback)` (la ruta es fija y calculada por el servidor). Se mantiene la resolución robusta de `frontend/dist`.

### Resultado y validación

- Prueba local: ruta absoluta con `.local` sin opción → 500 `Not Found`; con `{ dotfiles: "allow" }` → 200 HTML.
- `pnpm test`: 33 aprobadas, 0 fallidas, 4 omitidas por diseño.

## Avance — 2026-12-26 — Diagnóstico de frontend no encontrado en runtime instalado

### Objetivo

Hacer robusta la resolución del directorio `frontend/dist` en runtime y registrar qué petición provoca errores 500.

### Archivos involucrados

- `backend/src/app.ts`: `publicDirectory` se elige probando varios candidatos (`../../frontend/dist`, `../frontend/dist`, `process.cwd()/frontend/dist`, `../frontend/dist`) hasta encontrar `index.html`; se exporta.
- `backend/src/start.ts`: registra la ruta de frontend resuelta al arrancar.
- `backend/src/middleware/error-handler.ts`: el log incluye método y ruta (`Error no controlado en GET /...: mensaje`).

### Resultado y validación

- `pnpm test`: 33 aprobadas, 0 fallidas, 4 omitidas por diseño.

## Avance — 2026-12-26 — Fase 6: corrección del modo base de datos externa

### Objetivo

Corregir el arranque instalado con base de datos **externa** (URL de PostgreSQL), que no aplicaba migraciones ni creaba el administrador inicial.

### Archivos involucrados

- `backend/src/index.ts`: `startNormalMode` resuelve la URL (embebida o externa), ejecuta `runMigrations` y `createInitialAdmin` en ambos modos; el admin se crea solo si no existe (`upsert` con `update: {}`).
- `backend/src/setup/setup-app.ts`: valida que la URL externa empiece por `postgresql://` o `postgres://`.
- `backend/src/config.ts`: prioridad de variables de entorno con `trim() ||` (evita que un valor vacío anule la configuración de runtime); validación de URL de BD solo para modo externo.
- `backend/src/middleware/error-handler.ts`: registra `Error no controlado: <mensaje>` en consola.
- `backend/src/app.ts` y `contracts/src/index.ts`: rutas SPA `/configuracion/:section` y `safeReturnPath`.

### Resultado y validación

- `pnpm test`: 33 aprobadas, 0 fallidas, 4 omitidas por diseño.
- Prueba local de punta a punta con PostgreSQL temporal como base externa: `/healthz` 200, `GET /` 200 (`text/html`), login local 200 (migraciones y admin aplicados al arrancar).
- Sin secretos registrados.

## Avance — 2026-12-25 — Fase 6: asistente accesible por LAN durante la instalación

### Objetivo

Permitir abrir el asistente de instalación desde otro equipo (p. ej. Windows hacia la IP `192.168.243.130` de la VM) sin relajar la seguridad una vez instalado.

### Archivos involucrados

- `backend/src/config.ts`: la restricción de HTTP a localhost se aplica solo cuando `installed` es `true`.
- `backend/src/setup/setup-app.ts`: `startSetupServer` escucha en `config.bindHost`; al completar el asistente se exige HTTPS para `publicUrl` cuando el host no es loopback.
- `backend/src/setup/wizard-page.ts`: texto de ayuda actualizado (HTTP solo en localhost; acceso remoto con HTTPS).

### Resultado y validación

- `pnpm test`: 33 aprobadas, 0 fallidas, 4 omitidas por diseño.
- Runtime empaquetado arranca con `BIND_HOST=0.0.0.0` y `PUBLIC_URL=http://192.168.243.130:3125` en modo instalación y responde `GET /api/setup` 200.
- Sin secretos registrados.

## Avance — 2026-12-25 — Fase 6: corrección del empaquetado del runtime (pnpm deploy)

### Objetivo

Corregir el empaquetado del runtime portable, que fallaba al iniciar con `Cannot find package 'exit-hook'` porque la copia manual de `node_modules` no preservaba la estructura de symlinks de pnpm (`.pnpm`).

### Archivos involucrados

- `installer/package-runtime.js`: reescrito para usar `pnpm --filter @infraops/backend deploy installer/runtime/backend`, que genera un backend autocontenido con todas las dependencias transitivas. Copia `frontend/dist` a `installer/runtime/frontend/dist` y genera `start.sh`/`start.bat` en la raíz del runtime.
- `.gitignore`: agregado `installer/runtime/` (es generado).
- `installer/runtime/*`: retirados del índice de Git (`git rm --cached`).

### Resultado y validación
- `node installer/package-runtime.js` genera `runtime/backend/` (con `dist`, `prisma`, `node_modules` con `embedded-postgres` y `exit-hook`), `runtime/frontend/dist/`, `runtime/start.sh` y `runtime/start.bat`.
- El runtime empaquetado arranca en modo instalación y `GET /api/setup` responde `{"installed":false,...}`.
- Pendiente: probar el instalador completo en Ubuntu Server (reempaquetar con `pnpm deploy`).

## Avance — 2026-12-25 — Instalador "sin código": Fase 6 (instaladores nativos por SO)

### Objetivo

Crear los instaladores nativos para Windows y Linux (Ubuntu Server / Debian Server) que permitan a un usuario sin conocimientos de servidores instalar InfraOps sin tocar archivos de configuración ni la terminal.

### Archivos involucrados

- `installer/package-runtime.js` (nuevo): script de empaquetado del runtime portable. Copia `backend/dist`, `frontend/dist`, `contracts/dist`, `node_modules` y crea `start.bat` (Windows) y `start.sh` (Linux).
- `installer/runtime/` (generado): carpeta con el runtime portable listo para distribuir.
- `installer/install.ps1` (nuevo): script de PowerShell para Windows. Pregunta modo de instalación (global/usuario), ruta de instalación (con opción "Examinar" implícita via parámetro), copia el runtime, crea acceso directo en Escritorio y opcionalmente lanza la app.
- `installer/install.sh` (nuevo): script de Bash para Linux (Ubuntu/Debian). Equivalente al de PowerShell: crea directorios, copia runtime, configura `INFRAOPS_RUNTIME_DIR` en instalaciones globales, crea acceso directo en Escritorio y opcionalmente lanza la app.
- `docs/guias/GUIA_INSTALACION.md`: actualizada con la sección de pendiente para el instalador (ruta + Examinar, tecnología del instalador).

### Resultado y validación

- `pnpm lint`: sin errores.
- `pnpm test`: 33 pruebas aprobadas, 0 fallidas, 3 omitidas por diseño.
- `backend build` y `frontend build`: compilan correctamente con TypeScript estricto.
- El runtime portable incluye launchers para Windows y Linux, archivo de entorno de ejemplo y todos los módulos necesarios.
- Sin secretos registrados.

### Pendiente para validación del usuario

- Probar `installer/install.ps1` en Windows (instalación global y por usuario).
- Probar `installer/install.sh` en Ubuntu Server / Debian Server (instalación global y por usuario).
- Verificar que el asistente web se abre en `http://localhost:3000` tras la instalación.

## Avance — 2026-12-25 — Instalador "sin código": Fase 5 (Postgres embebido + migraciones automáticas)

### Objetivo

Implementar la página de gestión de certificados, la página de gestión de permisos por rol y el control de vistas basado en permisos, todo accesible solo por el admin de la aplicación.

### Archivos involucrados

- `backend/src/middleware/permission.ts` (nuevo): `requirePermission(permission)` middleware, falla cerrado con 403.
- `backend/src/controllers/settings-controller.ts` (nuevo): endpoints `GET/POST /api/settings/certificates` y `GET/POST /api/settings/permissions`. Validación criptográfica del par cert+clave (firma/verificación SHA256), almacenamiento con permisos 0600, auditoría, rate limiting, protección contra auto-bloqueo de permisos críticos.
- `backend/src/controllers/index.ts`: exporta `registerSettingsController`.
- `backend/src/app.ts`: registra `registerSettingsController`.
- `contracts/src/index.ts`: agrega `settings:manage` y `permissions:manage` a permisos por defecto de `admin`.
- `frontend/src/routes/Router.tsx`: agrega ítem "Configuración" y rutas `/configuracion`, `/configuracion/certificados`, `/configuracion/permisos`.
- `frontend/src/routes/settings.tsx` (nuevo): rutas de configuración.
- `frontend/src/pages/CertificatesPage.tsx` (nuevo): estado del cert + formulario cert/clave con react-hook-form + Zod.
- `frontend/src/pages/PermissionsPage.tsx` (nuevo): tabla de usuarios con checkboxes por permiso.

### Resultado y validación

- `pnpm lint`: sin errores.
- `pnpm test`: 33 pruebas aprobadas, 0 fallidas, 3 omitidas por diseño.
- Solo admin con `settings:manage` accede a certificados; solo usuarios con `permissions:manage` acceden a permisos.
- Las vistas y menús se ocultan por defecto; solo se muestran si el rol tiene el permiso asociado.
- Sin secretos registrados.

## Avance — 2026-12-25 — Instalador "sin código": ubicaciones de instalación (investigación y decisión)

### Objetivo

Investigar y decidir dónde se instala InfraOps y dónde guarda sus datos en cada sistema operativo, para dos modelos (global y por usuario), garantizando independencia del idioma del sistema.

### Archivos involucrados

- `docs/guias/GUIA_INSTALACION.md` (nuevo): matriz de ubicaciones (global/por usuario × Linux/Windows/macOS), elevación (sudo/UAC) e independencia del idioma.
- `backend/src/runtime/runtime-dir.ts`: resuelve el directorio de datos por usuario según XDG (`~/.local/share/infraops`), `~/Library/Application Support/InfraOps` (macOS) y `%LOCALAPPDATA%\InfraOps` (Windows); `INFRAOPS_RUNTIME_DIR` sigue teniendo prioridad (lo fija el instalador en instalaciones globales).
- `backend/test/runtime-dir.test.mjs` (nuevo): prueba la resolución por plataforma y `XDG_DATA_HOME`.

### Resultado y decisión

- Instalación global: binarios en `/opt/infraops` (Linux), `%ProgramFiles%\InfraOps` (Windows), `/Applications/InfraOps.app` (macOS); datos en `/var/opt/infraops`, `%ProgramData%\InfraOps` y `/Library/Application Support/InfraOps`.
- Instalación por usuario: sin permisos, siguiendo XDG / `%LOCALAPPDATA%` / `~/Library/Application Support`.
- Las rutas salen de variables de entorno y convenciones (FHS, XDG, Known Folders), no de nombres traducidos: independientes del idioma.
- El instalador (Fase 6) fijará `INFRAOPS_RUNTIME_DIR` en instalaciones globales. Sin secretos registrados.
- Validación: `pnpm lint` sin errores; `pnpm test` aprueba 33 pruebas, 0 fallidas y 4 omitidas por diseño.

## Avance — 2026-12-25 — Instalador "sin código": Fase 3 (asistente de instalación web)

### Objetivo

Añadir el modo instalación: cuando la app no está configurada arranca un asistente web en `http://127.0.0.1` que recoge tipo de instalación (Docker/sin Docker), base de datos (local/externa + URL), URL pública y administrador inicial; genera un certificado autofirmado y persiste la configuración marcando `installed`.

### Archivos involucrados

- `backend/src/runtime/runtime-config.ts`: esquema ampliado (`deployment`, `database`, `publicUrl`, `tls`, `admin`) y `updateRuntimeConfig`.
- `backend/src/runtime/tls.ts` (nuevo): certificado autofirmado con `selfsigned` (sin OpenSSL) y guardado en el directorio runtime (clave 0600).
- `backend/src/setup/` (nuevo): `setup-app.ts` (asistente + `/api/setup`), `wizard-page.ts` (página HTML autocontenida), `index.ts`.
- `backend/src/config.ts`: `databaseUrl`, `publicUrl` y rutas de certificado se resuelven desde la configuración de runtime; `installed`.
- `backend/src/index.ts`: despacha a modo instalación (`setup`) o modo normal (`start.ts`); `backend/src/start.ts` (nuevo) conserva el arranque normal.
- `backend/package.json` y `pnpm-lock.yaml`: dependencias `selfsigned` y `@types/selfsigned`.
- `backend/test/setup.test.mjs` (nuevo): 5 pruebas del asistente.

### Resultado y validación

- `pnpm lint` sin errores; `pnpm test` aprueba 32 pruebas, 0 fallidas y 3 omitidas por diseño (con `OPENSSL_BIN` apuntando al OpenSSL de Git, igual que en CI).
- El asistente valida con Zod, verifica la URL externa, hashea la contraseña con bcrypt (sin guardar texto plano) y persiste con permisos restrictivos. Sin secretos registrados.
- Estado: Fase 3 completada; Fase 4 (página «Configuración → Certificados») pendiente. La creación real del admin y las migraciones quedan para la fase 5 (arranque normal tras reinicio).

## Avance — 2026-12-25 — Instalador "sin código": Fase 2 (configuración de ejecución + secretos)

### Objetivo

Crear la capa de configuración de ejecución del instalador: un `config.json` persistente en el directorio runtime con secretos autogenerados en el primer arranque, sin depender de `.env` ni de Docker.

### Archivos involucrados

- `backend/src/runtime/runtime-dir.ts` (nuevo): resuelve el directorio runtime (`~/.infraops`, `%APPDATA%\InfraOps` o `INFRAOPS_RUNTIME_DIR`).
- `backend/src/runtime/runtime-config.ts` (nuevo): carga/valida `config.json` (Zod), genera y persiste `SESSION_SECRET` y `CREDENTIAL_ENCRYPTION_KEY` cuando faltan (prioridad: entorno → archivo → generación).
- `backend/src/runtime/index.ts` (nuevo): barril del módulo.
- `backend/src/config.ts`: `SESSION_SECRET` y `CREDENTIAL_ENCRYPTION_KEY` ahora se resuelven desde `loadRuntimeConfig()` en lugar de `required()` / `?? ""`.
- `backend/test/runtime-config.test.mjs` (nuevo): 6 pruebas (generación, persistencia, idempotencia, prioridad de entorno, permisos POSIX, archivos inválidos).

### Resultado y validación

- `pnpm lint` sin errores; `pnpm test` aprueba 27 pruebas, 0 fallidas y 3 omitidas por diseño (con `OPENSSL_BIN` apuntando al OpenSSL de Git, igual que en CI).
- El arranque es idempotente: no regenera secretos existentes y no escribe si provienen del entorno. Sin secretos registrados.
- Estado: Fase 2 completada; Fase 3 (asistente de instalación web) pendiente.

## Avance — 2026-12-25 — UI modular: Lote 6 (validación y cierre)

### Objetivo

Ejecutar la validación completa y cerrar el plan de UI modular.

### Archivos involucrados

- Validación: `pnpm lint`, `pnpm typecheck`, `pnpm test` y `git diff --check`.
- `docs/reglas/REGLAS_DESARROLLO.md`: inventario de átomos (`Button`, `ButtonLink`, `Field`, `Input`, `Select`, `TextArea`, `Panel`, `Badge`, `Status`) y `TextField` en la tabla de niveles; se retiró la nota «Pendiente» de inputs.
- `docs/planes/PLAN_UI_MODULAR.md`: estado final y checklist.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `pnpm lint`: 0 problemas. `pnpm typecheck`: correcto (contracts, backend y frontend). `pnpm test`: 22 pruebas aprobadas, 0 fallidas y 2 omitidas opcionales por diseño.
- `git diff --check`: sin errores de whitespace.
- Revisión visual del navegador a 1265 y 1920 px queda pendiente de confirmación del usuario.
- Estado: plan de UI modular completado. No se registraron secretos.

## Avance — 2026-12-25 — UI modular: Lote 5 (limpieza de ui.ts)

### Objetivo

Retirar de `ui.ts` las variantes que ya no se usan y confirmar que ningún componente repite utilidades que ya están en un átomo.

### Archivos involucrados

- `frontend/src/ui.ts`: eliminadas `button.small` y `button.wide` (sin uso) y la propiedad `button.base`; quedan `button.primary/dark/outline/danger/text/mini`, `panel` y `table`.
- `frontend/src/pages/Login.tsx`: el enlace SSO usa `cx(button.primary, "w-full")` en lugar de `button.wide`.

### Resultado y validación

- Los únicos `<input>`/`<select>`/`<textarea>` restantes en componentes son excepciones: el checkbox y el input JSON de excepciones en `UserPolicyTable`, y el enlace SSO (`<a>`); el resto usa `Input`/`Select`/`TextArea`.
- `corepack pnpm lint` sin errores; build del frontend correcto. Sin secretos registrados.
- Estado: Lote 5 completado; Lote 6 (validación final) pendiente.

## Avance — 2026-12-25 — UI modular: Lote 4 (plantillas y páginas)

### Objetivo

Migrar plantillas, páginas y el modal de token a los átomos (`Panel`, `Button`, `ButtonLink`, `Badge`, `Select`, `Field`, `Input`).

### Archivos involucrados

- `frontend/src/pages/Login.tsx`: email/contraseña con `Field`+`Input` (React Hook Form) y submit con `Button`.
- `frontend/src/pages/DashboardPages.tsx`: botones/enlaces a `Button`/`ButtonLink`, indicador de pendientes a `Badge`, paneles a `Panel`.
- `frontend/src/pages/CloudPage.tsx` y `ServerDetailsPage.tsx`: botones a `Button`, selects a `Select`, secciones a `Panel`.
- `frontend/src/routes/panel.tsx` (modal de token) y `routes/session.tsx`: botones a `Button`.
- `frontend/src/atoms/Input.tsx`: acepta `ref` (React 19) para funcionar con React Hook Form.
- Barrido de restos de lotes 2–3: `RequestError` usa `Button`; `CloudDiscovery` y `CloudRequests` usan `Panel`.
- `DashboardLayout` (cromo de barra lateral) y `ServerTerminal` quedan sin cambios.

### Resultado y validación

- `corepack pnpm lint` sin errores; build del frontend correcto. Sin secretos registrados.
- Única excepción: el enlace SSO de `Login` sigue como `<a>` con clases de `ui.ts` (no es un `Link` interno).
- Estado: Lote 4 completado; Lote 5 (limpieza de `ui.ts`) pendiente.

## Avance — 2026-12-25 — UI modular: Lote 3 (organismos)

### Objetivo

Migrar los organismos a los átomos (`Field`, `Input`, `Select`, `TextArea`, `Button`).

### Archivos involucrados

- `frontend/src/organisms/CloudConnectionForm.tsx` y `ServerFormModal.tsx`: los `<select>`/`<textarea>`/botones pasan a `Field`+`Select`/`TextArea` y `Button`; los inputs de texto siguen con `TextField` (que ya compone `Field`+`Input`).
- `frontend/src/organisms/CloudDiscovery.tsx`, `CloudRequests.tsx` y `UserPolicyTable.tsx`: `Select`/`Button` reemplazan selects y botones repetidos.
- `frontend/src/atoms/Select.tsx`: se quitó `w-full` de la base (además de `min-h`) para que cada uso fije ancho y alto sin conflictos.
- `ActivityList.tsx` (ya usa `Status`) y `ServerTerminal.tsx` (cromo propio de terminal) se dejan sin cambios.

### Resultado y validación

- `corepack pnpm lint` sin errores; build del frontend correcto. Sin secretos registrados.
- Estado: Lote 3 completado; Lote 4 (plantillas y páginas) pendiente.

## Avance — 2026-12-25 — UI modular: Lote 2 (moléculas)

### Objetivo

Migrar las moléculas que componen inputs y acciones para consumir los átomos.

### Archivos involucrados

- `frontend/src/molecules/TextField.tsx`: ahora compone `Field + Input`.
- `frontend/src/molecules/ServiceRow.tsx`: ahora usa `Select + Button`.
- `frontend/src/atoms/Select.tsx`: se quitó `min-h-[44px]` de la base para que cada uso fije su altura (evita conflictos de utilidades).

### Resultado y validación

- `EmptyState`, `Headings`, `QueryPage` y `RequestError` no necesitan `Panel`/`Badge` (son mensajes/encabezados centrados); se dejan igual.
- `corepack pnpm lint` sin errores; build del frontend correcto. Sin secretos registrados.
- Estado: Lote 2 completado; Lote 3 (organismos) pendiente.

## Avance — 2026-12-25 — UI modular: Lote 1 (átomos)

### Objetivo

Crear los átomos base del sistema de UI modular.

### Archivos involucrados

- `frontend/src/atoms/{Button,ButtonLink,Field,Input,Select,TextArea,Panel,Badge}.tsx` (nuevos) y `frontend/src/atoms/index.ts` (reexporta los 8 + `Status`).

### Resultado y validación

- Átomos creados reutilizando las variantes de `ui.ts` (`button`, `panel`, `cx`); sin migrar aún las moléculas/organismos.
- `corepack pnpm lint` sin errores; build del frontend correcto. Sin secretos registrados.
- Estado: Lote 1 completado; Lote 2 (moléculas) pendiente.

## Avance — 2026-12-25 — Plan de UI modular

### Objetivo

Crear el plan para modularizar la interfaz en un sistema atómico reutilizable, incorporando el átomo de inputs que estaba pendiente.

### Archivos involucrados

- `docs/planes/PLAN_UI_MODULAR.md` (nuevo): inventario de átomos (`Button`, `ButtonLink`, `Field`, `Input`, `Select`, `TextArea`, `Panel`, `Badge`), pasos por lotes atómicos, archivos, riesgos y validación.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado

- El plan define los 8 átomos a crear además de `Status`, la migración de moléculas/organismos/páginas para consumirlos y la limpieza de variantes duplicadas en `ui.ts`.
- Estado: plan **propuesto**, pendiente de confirmación para empezar. No se registraron secretos.

## Avance — 2026-12-25 — Convención de componentes y utilidades

### Objetivo

Fijar en el catálogo cómo se crean los componentes, qué funciones se reutilizan y dónde van las utilidades compartidas, y registrar el átomo de inputs como pendiente.

### Archivos involucrados

- `docs/reglas/REGLAS_DESARROLLO.md`: nuevas secciones «Cómo crear un componente», «Reutilizar y crear utilidades» y «Pendiente».
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado

- La convención queda explícita: orden atómico (`atoms → molecules → organisms → templates → pages → routes`), estilo solo con utilidades Tailwind, presentación por props y lógica en hooks/servicios.
- Se documenta reutilizar `ui.ts` (`button`, `panel`, `table`, `cx`) y crear ahí las variantes nuevas; y reutilizar `api.ts`, `validation.ts`, `format.ts`, `permissions.ts`, `@infraops/contracts`, los hooks y los barriles.
- Pendiente (para después): falta el átomo de inputs (`Input`/`Select`/`TextArea`); hoy los campos se estilizan con utilidades repetidas en `TextField`, `Login`, `CloudConnectionForm`, `ServerFormModal` y `UserPolicyTable`.
- No se registraron secretos.

## Avance — 2026-12-25 — Fase 7: validación y cierre

### Objetivo

Cerrar el plan de buenas prácticas ejecutando la validación completa, actualizando el catálogo de desarrollo con los archivos nuevos y dejando el registro final.

### Archivos involucrados

- Validación: `pnpm lint`, `pnpm typecheck`, `pnpm test` y `git diff --check`.
- `docs/reglas/REGLAS_DESARROLLO.md`: actualizado con middlewares (`middleware/index.ts`), barrels (`index.ts` de frontend/backend), `ui.ts`, PrimeReact sin tema y `motion`.
- `docs/planes/PLAN_BUENAS_PRACTICAS_ESTRUCTURA.md`: estado final y checklist.
- `docs/registros/CONTEXTO.md`: este registro.

### Resultado y validación

- `pnpm lint`: 0 problemas. `pnpm typecheck`: correcto en contracts, backend y frontend. `pnpm test`: compila el workspace y aprueba 22 pruebas, 0 fallidas y 2 omitidas opcionales por diseño.
- `git diff --check`: sin errores de whitespace.
- Revisión visual del navegador a 1265 y 1920 px queda pendiente de confirmación del usuario (no hay navegador autorizado en este entorno).
- Estado: Fases 1–7 completadas. No se registraron secretos.

## Avance — 2026-12-25 — Fase 6 (revisión): migración completa a Tailwind + Motion, sin CSS propio

### Objetivo

Reescribir toda la interfaz con utilidades Tailwind, eliminar el CSS propio (componentes y hojas), estilizar PrimeReact sin tema y usar Motion para las animaciones, según lo pedido por el usuario.

### Archivos involucrados

- `frontend/src/styles.css`: reducido a `@import "tailwindcss"`, tokens `@theme` (colores y fuentes) y `@layer base` mínima (fuente, fondo, antialiasing).
- `frontend/src/visual-refresh.css`: eliminado.
- `frontend/src/main.tsx`: retirados `primereact/resources/themes/lara-light-teal/theme.css`, `primereact/resources/primereact.min.css` y `primeicons/primeicons.css`; `PrimeReactProvider` con `unstyled: true`.
- `frontend/src/ui.ts` (nuevo): variantes de botón, panel y tabla como cadenas de clases Tailwind.
- Reescritos con utilidades Tailwind: `atoms/Status.tsx`, `molecules/*`, `organisms/*` (salvo la terminal que conserva `@xterm/xterm/css/xterm.css`), `templates/DashboardLayout.tsx`, `pages/{Login,Dashboard,DashboardPages,CloudPage,ServerDetailsPage}.tsx`, `routes/{panel,session}.tsx`.
- `frontend/src/pages/Dashboard.tsx`: toast con `motion` (`AnimatePresence`, `MotionConfig reducedMotion="user"`).
- `frontend/package.json` y `pnpm-lock.yaml`: añadida `motion`; retirada `primeicons`.

### Resultado y validación

- El bundle CSS de Vite pasó de ~240 kB a ~34 kB (más la hoja de xterm de 3.6 kB); el código de componente ya no tiene reglas CSS propias.
- PrimeReact (`Chart`, `DataTable`/`Column`) se estiliza con `pt` en modo `unstyled`; xterm conserva su hoja.
- `corepack pnpm lint` sin errores; `corepack pnpm typecheck` correcto; `corepack pnpm test` compiló y aprobó 22 pruebas, 0 fallidas y 2 omitidas opcionales.
- Revisión visual a 1265 y 1920 px pendiente de confirmación del usuario (sin navegador autorizado en este entorno).
- Estado: Fase 6 completada (migración completa); Fase 7 (cierre/validación) pendiente. No se registraron secretos.

## Avance — 2026-12-24 — Fase 5: archivos barril (`index.ts`)

### Objetivo

Crear barriles (`index.ts`) en los directorios de backend y frontend reexportando solo los símbolos públicos, migrar las importaciones entre capas para consumirlos y evitar imports circulares y pérdida de code-splitting.

### Archivos involucrados

- Backend (barriles nuevos): `middleware/index.ts`, `interfaces/index.ts`, `services/index.ts`, `models/index.ts`, `controllers/index.ts`.
- Backend (imports migrados): `app.ts`, `index.ts`, `graphql/schema.ts`, `controllers/auth-controller.ts`, `controllers/graphql-controller.ts`, `controllers/mcp-controller.ts`, `controllers/terminal-controller.ts`, `controllers/cloud-controller.ts`.
- Frontend (barriles nuevos): `atoms/index.ts`, `molecules/index.ts`, `organisms/index.ts`, `hooks/index.ts`, `pages/index.ts`, `routes/index.ts`, `templates/index.ts`.
- Frontend (imports migrados): `App.tsx`, `routes/Router.tsx`, `routes/panel.tsx`, `routes/session.tsx`, `pages/{CloudPage,Dashboard,DashboardPages,ServerDetailsPage}.tsx`, `organisms/{ActivityList,CloudConnectionForm,CloudDiscovery,CloudRequests,ServerFormModal}.tsx`.
- Documentación: `docs/planes/PLAN_BUENAS_PRACTICAS_ESTRUCTURA.md`, `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- Barriles creados en los 12 directorios previstos y consumidos por las importaciones entre capas; se conservan los existentes (`contracts/src/index.ts`, `connectors/index.ts`, `cloud/index.ts`).
- `ServerTerminal` queda fuera del barril de organismos y sigue con `import()` dinámico; el build de Vite mantiene el chunk separado de xterm.js.
- Imports directos conservados donde un barril crearía ciclos (servicios entre sí, `cloud-controller` → `graphql-controller`, `pages` ↔ `routes`).
- `corepack pnpm lint` sin errores; `corepack pnpm typecheck` correcto en contracts, backend y frontend.
- `corepack pnpm test` (con OpenSSL de Git en `PATH`): 22 pruebas aprobadas, 0 fallidas y 2 omitidas opcionales por diseño.
- Estado: Fase 5 completada; Fases 6–7 pendientes de confirmación explícita. No se registraron secretos.

## Avance — 2026-12-24 — Fase 4: ESLint con reglas esenciales

### Objetivo

Instalar ESLint en el workspace con flat config y reglas esenciales para TypeScript y React, corregir los hallazgos iniciales y ejecutar el lint en CI.

### Archivos involucrados

- `eslint.config.mjs` (nuevo): flat config con `typescript-eslint` recomendado, `no-unused-vars`, `no-floating-promises`, `consistent-type-imports`, `react-hooks/rules-of-hooks` y `react-hooks/exhaustive-deps`; ignora `dist`, `node_modules` y `backend/src/generated`.
- `package.json` y `pnpm-lock.yaml`: devDependencies `eslint`, `typescript-eslint` y `eslint-plugin-react-hooks`; script `lint`.
- `.github/workflows/ci.yml`: paso `Lint` antes de `Typecheck` y `Build and test`.
- Correcciones de lint:
  - `backend/src/controllers/auth-controller.ts`, `graphql-controller.ts`, `terminal-controller.ts`: imports solo de tipo con `import type`.
  - `backend/src/interfaces/infrastructure-repository.ts`, `backend/src/models/prisma-infrastructure-repository.ts`: retirados `ConnectorType` y `OsType` sin uso.
  - `frontend/src/organisms/ActivityList.tsx`: retirado `EmptyState` sin uso.
  - `frontend/src/hooks/useReadiness.ts`: llamadas a `check()` con `.catch(() => undefined)` en montaje e intervalo.
- Documentación: `README.md`, `docs/planes/PLAN_BUENAS_PRACTICAS_ESTRUCTURA.md`, `docs/reglas/REGLAS_DESARROLLO.md`.

### Resultado y validación

- `corepack pnpm lint` finalizó sin errores (0 problemas).
- `corepack pnpm typecheck` finalizó correctamente en contracts, backend y frontend.
- `corepack pnpm test` (con OpenSSL de Git en `PATH`) compiló el workspace y aprobó 22 pruebas, 0 fallidas y 2 omitidas opcionales por diseño.
- Reglas React limitadas a las esenciales acordadas (`rules-of-hooks`, `exhaustive-deps`); las reglas adicionales de React Compiler no se activaron en esta fase.
- Estado: Fase 4 completada; Fases 5–7 pendientes de confirmación explícita. No se registraron secretos.

## Avance — 2026-12-24 — Fase 3: aplicación de skills de buenas prácticas backend/frontend

### Objetivo

Cargar y aplicar `nodejs-backend-patterns` al backend y `vercel-react-best-practices` al frontend sin cambiar contratos, permisos ni planes de fases posteriores.

### Archivos involucrados

- Backend:
  - `backend/src/middleware/error-handler.ts` (nuevo): `notFound` (404 JSON) y `errorHandler` (400 para `ZodError`, 500 con mensaje saneado) extraídos de `app.ts`.
  - `backend/src/app.ts`: usa `notFound` y `errorHandler` importados; conserva orden de middlewares y respuestas.
  - `backend/src/controllers/mcp-controller.ts`: `servers.list` y `actions.list` capturan errores con `toolError`; `transport.close()` captura rechazos al cerrar la respuesta.
- Frontend:
  - `frontend/src/pages/Dashboard.tsx`: `PanelShell` memoiza `showToast`, `handleError`, `feedback`, `logout` y el valor de contexto del `Outlet` con `useCallback`/`useMemo`.
  - `frontend/src/pages/DashboardPages.tsx`: `OverviewPage` agrega estados, tasa de éxito y tendencia de siete días en una sola pasada con `useMemo`; `statusLabels`, `statuses`, opciones de Chart y renderizadores de columnas viven a nivel de módulo.
- Documentación: `docs/reglas/REGLAS_DESARROLLO.md` y `docs/planes/PLAN_BUENAS_PRACTICAS_ESTRUCTURA.md`.

### Resultado y validación

- `corepack pnpm typecheck` finalizó correctamente en contracts, backend y frontend.
- `corepack pnpm test` (con OpenSSL de Git en `PATH`) compiló el workspace y aprobó 22 pruebas, 0 fallidas y 2 omitidas opcionales por diseño; Vite mantiene el aviso de tamaño del bundle principal.
- Estado: Fase 3 completada; Fases 4–7 pendientes de confirmación explícita. No se registraron secretos.

## Avance — 2026-12-23 — Cierre de Fase 2: límites de responsabilidad backend/frontend

### Objetivo

Completar la auditoría de responsabilidades de la Fase 2 corrigiendo los 7 desvíos detectados y centralizando auth, alcance y auditoría en servicios sin romper contratos, atomicidad ni pruebas.

### Archivos involucrados

- Backend:
  - `backend/src/middleware/session.ts` (nuevo): `createSessionMiddleware` compartido por `app.ts` y la terminal.
  - `backend/src/interfaces/infrastructure-repository.ts`, `backend/src/interfaces/cloud-repository.ts`, `backend/src/interfaces/cloud-connection-repository.ts`: contratos de persistencia con `ServerScope`, `ActionFilter`, `ActionActor`, `CloudAuditSpec` y primitivas de usuario/token; la política queda en servicios.
  - `backend/src/models/prisma-infrastructure-repository.ts`, `prisma-cloud-repository.ts`, `prisma-cloud-connection-repository.ts`: persistencia y auditoría transaccional con la especificación recibida del servicio.
  - `backend/src/services/authentication-service.ts`, `infrastructure-service.ts`, `cloud-service.ts`, `cloud-connection-service.ts`: concentran política de auth, alcance, permisos y definición de eventos de auditoría.
  - `backend/src/controllers/graphql-controller.ts`, `mcp-controller.ts`, `auth-controller.ts`, `terminal-controller.ts`, `backend/src/graphql/schema.ts`, `backend/src/app.ts`, `backend/src/index.ts`: adaptación HTTP/GraphQL/MCP y delegación en servicios.
  - `backend/test/terminal.test.mjs`: import de `createSessionMiddleware` y nueva firma de `attachTerminalGateway`.
- Frontend:
  - `frontend/src/hooks/useServerDetails.ts` (nuevo) y `frontend/src/pages/ServerDetailsPage.tsx`: el hook coordina consultas, comprobación de conexión, cancelación y terminal; la página solo compone.
  - `frontend/src/validation.ts`, `frontend/src/hooks/useInventory.ts`, `frontend/src/organisms/ServerFormModal.tsx`: `ServerForm` y `emptyForm` compartidos desde validación.
  - `frontend/src/hooks/useAuthProviders.ts` (nuevo) y `frontend/src/routes/session.tsx`: carga, error y reintento de proveedores fuera de la ruta.
  - `frontend/src/hooks/useCloudConnectionForm.ts`, `frontend/src/organisms/CloudConnectionForm.tsx`, `frontend/src/pages/CloudPage.tsx`: formulario cloud controlado por el hook, validación Zod y transformación `regionsText`→`regions` centralizadas.
- Documentación: `docs/planes/PLAN_BUENAS_PRACTICAS_ESTRUCTURA.md`, `docs/reglas/REGLAS_DESARROLLO.md` y este registro.

### Resultado y validación

- `mcp-controller.ts` ya no depende de `InfrastructureRepository`; `auth-controller.ts` audita sesiones mediante `AuthenticationService`; `terminal-controller.ts` autoriza con `InfrastructureService.authorizeTerminalConnection`.
- La auditoría cloud conserva sus nombres de evento y se escribe en la misma transacción Prisma mediante `CloudAuditSpec` definido en los servicios.
- Validación: `pnpm typecheck` pasado (contracts, backend y frontend); `pnpm test` con OpenSSL de Git en `PATH` aprobó 22 pruebas, omitió 2 por diseño y no tuvo fallos; `git diff --check` sin errores de whitespace.
- **Estado:** Fase 2 completada; Fases 3–7 pendientes de confirmación explícita del usuario. No se registraron secretos.

## Avance — 2026-12-23 — Auditoría de responsabilidades (Fase 2)

- Se auditó la totalidad de `backend/src` (41 `.ts`, sin `generated/`) y `frontend/src` (40 `.ts`/`.tsx`) frente a `docs/reglas/REGLAS_DESARROLLO.md`.
- Se extrajeron de `backend/src/app.ts` los middlewares `backend/src/middleware/security-headers.ts`, `backend/src/middleware/origin-check.ts` y `backend/src/middleware/cache-control.ts`, conservando orden de registro, cabeceras de seguridad, validación de origen y `Cache-Control: no-store` en rutas API, `/readyz` y fallback HTML.
- Se corrigió un import tardío en `frontend/src/organisms/CloudRequests.tsx`; no se detectaron otros desvíos que exigieran mover código o reordenar archivos.
- Validación: `pnpm typecheck` terminó correctamente; `pnpm test` aprobó 22 pruebas, omitió 2 por diseño y no tuvo fallos (la suite requirió OpenSSL de Git en el `PATH`). La compilación de Vite mantiene el aviso de tamaño del bundle principal.
- Estado: Fases 1 y 2 completadas; Fase 3 pendiente de confirmación. Plan: `docs/planes/PLAN_BUENAS_PRACTICAS_ESTRUCTURA.md`. No se registraron datos sensibles.

## Avance — 2026-12-23 — Reorganización documental y buenas prácticas

- Se creó la rama `chore/buenas-practicas-estructura` con el plan `docs/planes/PLAN_BUENAS_PRACTICAS_ESTRUCTURA.md`.
- Fase 1: la documentación pasó a `docs/planes/` (`PLAN_*.md`), `docs/guias/` (`GUIA_NUBE.md`, `MANUAL_USUARIO.md`), `docs/reglas/` (`REGLAS_DESARROLLO.md`, `REGLAS_GIT_LOCAL.md`) y `docs/registros/` (`CONTEXTO.md`); `README.md` y `AGENTS.md` permanecen en la raíz. Se conservó la versión actualizada de `PLAN_MCP_DISPONIBILIDAD.md` y se retiró la copia anterior de `docs/`.
- `AGENTS.md` exige leer la skill de buenas prácticas según el paquete antes de modificar código y registra que toda la documentación vive en `docs/`.
- Estado: Fase 1 completada; Fase 2 (auditoría de responsabilidades) pendiente. No se registraron datos sensibles.
- Validación Fase 1: comprobación automática de enlaces relativos en `AGENTS.md`, `README.md` y `docs/**/*.md` sin destinos rotos; `git check-ignore` confirmó que `REGLAS_GIT_LOCAL.md` sigue excluido en su nueva ruta.

## Avance — Disponibilidad MCP

- Se implementó `GET /readyz` con comprobación PostgreSQL, respuestas públicas estables 200/503 y errores internos ocultos; `/healthz` conserva su respuesta. La pantalla Acceso MCP consulta readiness al entrar y cada 30 segundos, permite reintento, muestra la última comprobación y cancela el ciclo al desmontar.
- Se añadieron pruebas in-process que inyectan éxito/fallo y cubren el proxy local; no requieren PostgreSQL ni servicios externos.
- Validación: `corepack pnpm run build` y `corepack pnpm --filter @infraops/frontend run build` finalizaron correctamente; `node --test backend/test/readiness.test.mjs frontend/test/dev-proxy.test.mjs` aprobó las 2 pruebas; `git diff --check` finalizó sin errores de whitespace. La suite de panel existente no pudo arrancar porque este entorno no tiene `openssl`; readiness se aisló en una prueba HTTP local sin TLS ni DB.
- Estado: implementación completa.
- Plan: `PLAN_MCP_DISPONIBILIDAD.md`. No se registraron datos sensibles.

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

Documentar el diseño atómico, las responsabilidades de las funciones y los recursos que se deben reutilizar en [REGLAS_DESARROLLO.md](../reglas/REGLAS_DESARROLLO.md).

## Implementado

- [MANUAL_USUARIO.md](../guias/MANUAL_USUARIO.md) documenta el acceso, los perfiles, las contraseñas locales y SSO, el inventario, las aprobaciones y los tokens.

- [AGENTS.md](../../AGENTS.md) registra las responsabilidades de Astra, Sol y Luna.
- El espacio de trabajo usa `backend/`, `frontend/` y `contracts/` con un solo lockfile pnpm. Express sirve el panel compilado, GraphQL y MCP en Compose/producción HTTPS. En desarrollo, Vite sirve el panel por HTTP y proxifica las rutas de API al backend HTTP.
- React Router usa un único árbol con layouts anidados para sesión, panel e inventario. El guard valida el destino de retorno y distingue sesión ausente, prohibición e indisponibilidad. Las pantallas montan sus propios hooks y usan enlaces navegables. La rama de inventario comparte los datos entre lista y detalle. El detalle cancela consultas cuando cambia el host o la revisión del inventario.
- El backend aplica permisos y alcance. GraphQL exige sesión humana, MCP exige token personal y la aprobación requiere a otra persona. Los cuatro perfiles locales siguen disponibles en desarrollo y pruebas. Producción exige OIDC y rechaza las sesiones y los tokens que pertenecen a identidades locales.
- `checkServerConnection` exige un servidor registrado, permiso de inventario y conexión, y alcance sobre ese servidor. SSH verifica la huella y ejecuta solo `hostname` con tamaño y tiempo acotados. WinRM valida el certificado TLS y pasa el modo y los argumentos al comando remoto. La auditoría registra si se confirmó la conexión.
- OIDC comprueba la firma del token de identidad con el JWKS del proveedor. Una falla transitoria de descubrimiento permite un nuevo intento.
- La migración de Prisma conserva el alcance de datos existentes con un indicador de alcance general y una lista no nula de servidores.
- [README.md](../../README.md) describe instalación, rutas, permisos y pruebas. [REGLAS_DESARROLLO.md](../reglas/REGLAS_DESARROLLO.md) enlaza los componentes, hooks y contratos del panel y documenta cómo mantenerlos.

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
- [GUIA_NUBE.md](../guias/GUIA_NUBE.md) explica identidades, permisos, configuración Linux, comportamiento de apagado y conciliación. El catálogo de componentes incluye los hooks y organismos cloud.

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
