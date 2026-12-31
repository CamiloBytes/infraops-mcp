# Guía: bootstrap seguro de helpers y `sudoers` (Opción A)

**Fecha:** 2026-12-31  
**Rama:** `feature/cobertura-empresarial`  
**Alcance:** implementación de la Opción A del informe `INFORME_AUTOMATIZACION_SEGURA_SUDOERS.md` (fases 1 y 2) para servidores Linux gestionados por InfraOps MCP.

## Objetivo

Configurar helpers root, `sudoers` acotado y el resto de operaciones Linux mediante una operación aprobada (`linux.bootstrap.profile.apply`), sin sobrescribir archivos ajenos, con backup, validación completa, bloqueo de concurrencia, detección de deriva, rollback automático y `sudoers` limitado exclusivamente a helpers versionados.

## Componentes implementados

### 1. Bootstrap endurecido

- Plantilla versionada: `scripts/templates/infraops-bootstrap-helper.sh`.
- Generador: `scripts/generate-bootstrap-helper.mjs` (incluye `--check` para verificar sincronización).
- Helper generado: `installer/helpers/infraops-bootstrap-helper`.
- Acciones del helper: `state <perfil> <usuario>`, `apply <perfil> <usuario>`, `rollback <perfil> <usuario> <backup_previo|->`.

Comportamiento de `apply`:

1. Valida perfil (`helpers` o `base`) y usuario local normal (UID >= 1000, nunca `root`).
2. Toma bloqueo exclusivo no bloqueante con `flock` en `/run/lock/infraops-bootstrap.lock`.
3. Detecta conflictos con archivos no gestionados por InfraOps:
   - `/usr/local/sbin/<helper>` debe ser symlink administrado hacia `/usr/local/lib/infraops/helpers/` o archivo idéntico al helper embebido; durante la primera migración desde el bootstrap anterior se aceptan como legado si existen marcadores antiguos `/var/lib/infraops/bootstrap-*.version` y aún no existe el estado nuevo.
   - El `sudoers` destino y el `sudoers` legado deben estar ausentes o tener cabecera `# INFRAOPS MANAGED`.
   - Cualquier conflicto bloquea el preflight de la operación con la lista de rutas.
4. Crea backup atómico en `/var/lib/infraops/backups/bootstrap-<usuario>-<UTC>-<pid>/` (permisos `0700`) con manifiesto de existencia y copia de helpers, `sudoers`, estado y marcadores previos.
5. Para el perfil `base`, instala paquetes base con `apt`, `dnf`, `yum` o `zypper`.
6. Instala los 23 helpers embebidos en `/usr/local/lib/infraops/helpers/<bundle_hash>/` (directorio inmutable por hash), verificando SHA-256 individual, y publica symlinks atómicos en `/usr/local/sbin/`.
7. Genera `/etc/sudoers.d/90-infraops-<host>-<usuario>` (sin extensión `.conf`: `sudo` ignora archivos de `sudoers.d` que contienen `.`). El archivo contiene solo reglas para `/usr/local/sbin/infraops-*` y para las rutas versionadas, además del propio `infraops-bootstrap-helper`.
8. Valida el fragmento con `visudo -cf`, lo publica atómicamente, ejecuta `visudo -c` sobre el árbol completo y verifica la política efectiva con `sudo -n -l -U <usuario>`.
9. Si existe el `sudoers` legado administrado por InfraOps (`/etc/sudoers.d/infraops-managed-<usuario>`), lo elimina tras publicar el nuevo y vuelve a validar el árbol completo.
10. Ejecuta `restorecon` cuando SELinux está disponible.
11. Escribe estado en `/var/lib/infraops/state/`:
    - `bootstrap-<usuario>.state` con hash del bundle, hash del `sudoers`, hash del helper ancla, último backup y fecha.
    - `bootstrap-<perfil>-<usuario>.version` con el hash aplicado del perfil.
12. Ante cualquier error, el `trap EXIT` restaura automáticamente el backup (helpers, symlinks, `sudoers`, estado y marcadores).

Comportamiento de `state`:

Devuelve una línea con formato:

```text
available|applied|drift|bundleHash|appliedHash|sudoersFile|sudoersHash|backupId|conflicts
```

- `applied=1` solo si el marcador del perfil coincide con el bundle actual y se verifican hashes de todos los helpers versionados, symlinks, `sudoers`, marcador y hash del helper ancla.
- `drift` reporta `none`, `not_applied`, `bundle_changed`, `state_drift`, `missing_version`, `helper_drift`, `sudoers_drift`, `sudoers_missing`, `anchor_changed`, etc.
- `conflicts` lista rutas separadas por coma o `-`.
- El backend acepta también el formato antiguo de 3 campos para compatibilidad durante despliegues graduales.

### 2. Sudoers solo para helpers (fase 2)

El `sudoers` generado ya no incluye comandos directos (`systemctl`, `sysctl`, `apt-get`, `dnf`, `yum`, `zypper`, `useradd`, `userdel`, `usermod`, `passwd`, `groupadd`, `groupdel`, `gpasswd`, `firewall-cmd`, `ufw`, `sshd`, `nginx`, `apache2ctl`, `httpd`, `haproxy`, `caddy`, `a2ensite`, `a2dissite`, `nft`, `iptables`, `cat`, `rm`, `tee`). Todos esos accesos pasan por helpers con acciones allowlist:

| Helper nuevo/ampliado | Acciones |
| --- | --- |
| `infraops-service-helper` | `start`, `stop`, `restart`, `reload`, `enable`, `disable`, `mask`, `unmask` sobre unidad validada |
| `infraops-sysctl-helper` | `set <clave> <valor>` con allowlist y rangos |
| `infraops-package-helper` | `install`, `remove`, `security-update`, `clean-cache` para apt/dnf/yum/zypper |
| `infraops-ssh-helper` | `directives`, `test`, `dropin-read`, `dropin-write`, `dropin-remove` |
| `infraops-firewall-helper` | `backend`, `port-read`, `port-set`, `rules` |
| `infraops-web-config-helper` | `test <motor>`, `a2site <enable\|disable> <sitio>` |
| `infraops-access-helper` (ampliado) | además de `ssh-key` y `sudoers-template`: `user-status`, `user-create`, `user-delete`, `user-lock`, `user-shell`, `group-create`, `group-delete`, `group-member` |

Los helpers de fases anteriores (`network`, `storage`, `fs`, `security`, `cron`, `log`, `backup`, `app`, `tls`, `web-site`, `web-engine`, `nginx-site`, `httpd-site`, `power`, `repo`, `kernel`) se mantienen embebidos y versionados.

### 3. Backend

- `backend/src/interfaces/server-connector.ts`: `LinuxBootstrapState` ampliado (`drift`, `appliedHash`, `sudoersFile`, `sudoersHash`, `backupId`, `conflicts`) y método `rollbackLinuxBootstrapProfile`.
- `backend/src/connectors/ssh-connector.ts`: parser del nuevo estado y compatibilidad con formato antiguo; invocación de `rollback`; migración de todas las operaciones Linux para usar los helpers anteriores.
- `backend/src/connectors/linux-hardening.ts`: inventario SSH vía `infraops-ssh-helper directives`.
- `backend/src/operations/linux/bootstrap.ts`: `linux.bootstrap.profile.apply` ahora es `supportsRollback: true`, rechaza conflictos en preflight, expone deriva/hash/backup en el resultado y en rollback llama a `rollbackLinuxBootstrapProfile` con el backup previo del snapshot.

## Flujo de uso en un servidor existente (migración)

1. Desplegar el backend/frontend actualizado en `.130` y hacer `git pull` en el servidor gestionado.
2. Instalar una sola vez el nuevo `installer/helpers/infraops-bootstrap-helper` en `/usr/local/sbin/` (el `sudoers` anterior ya permitía ejecutar el helper de bootstrap). Si el servidor es nuevo, instalar también la regla mínima `/usr/local/sbin/infraops-bootstrap-helper *`.
3. Solicitar `linux.bootstrap.profile.apply` con `{"profile":"helpers"}` (o `base`) y aprobar las 2 aprobaciones en el panel.
4. Verificar que el resultado reporte `verified: true`, `bootstrapBundleHash`, `bootstrapSudoersFile`, `bootstrapBackupId` y que el estado quede `applied`.
5. Validar en el host:
   - `sudo -l -U <usuario>` solo muestre reglas `/usr/local/sbin/infraops-*` y las rutas versionadas.
   - `ls -l /usr/local/sbin/infraops-*` sean symlinks a `/usr/local/lib/infraops/helpers/<hash>/`.
   - `visudo -c` sea correcto.
   - Operaciones reales (servicio, firewall, SSH, paquetes, etc.) funcionen usando los helpers nuevos.
6. Prueba de rollback: firmar/aprobar una aplicación, y si se desea validar restauración, ejecutar `rollback` con el backup previo (o inducir un fallo controlado en laboratorio); verificar que helpers, `sudoers` y estado vuelvan al punto anterior.

## Pruebas automáticas

- `pnpm build` / `pnpm lint` correctos.
- `node --test backend/test/helpers-versioned.test.mjs`: verifica helpers referenciados y sincronización del bootstrap generado (`--check`).
- `backend/test/operations.test.mjs`: comandos nuevos por helper y estado/rollback del bootstrap.
- Suite completa: `pnpm test` (con `OPENSSL_BIN` configurado en Windows si aplica).

## Pendiente de validación en vivo

- Desplegar el backend actualizado en `.130`, actualizar el helper de bootstrap en Rocky y ejecutar `linux.bootstrap.profile.apply helpers` con aprobación manual.
- Verificar `sudo -l -U camilo` sin comandos directos, helpers versionados, backup, estado y rollback.
- Repetir en Debian 13 y Ubuntu 26.04; validar operaciones de servicio, firewall, paquetes, SSH, usuarios/grupos, web y acceso con el `sudoers` reducido.
- Probar rechazo de conflictos creando un archivo ajeno en una ruta de helper en un laboratorio limpio.
