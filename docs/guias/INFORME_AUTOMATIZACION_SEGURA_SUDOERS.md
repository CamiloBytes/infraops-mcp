# Informe: automatización segura de configuración, helpers y `sudoers`

**Fecha:** 2026-12-31  
**Alcance:** provisión y configuración automatizada de servidores Linux por InfraOps MCP (helpers root, `sudoers`, `infraops-bootstrap-helper` y agente de salida).  
**Objetivo:** evaluar el riesgo de instalar/actualizar `sudoers` y helpers en servidores que ya tienen configuración propia y proponer un diseño seguro para automatizar la configuración con aprobación humana.

---

## 1. Resumen ejecutivo

La automatización actual (`linux.bootstrap.profile.apply` + `infraops-bootstrap-helper`) funciona, pero **todavía no es suficientemente segura para aplicarla de forma indiscriminada en servidores existentes**:

1. Sobrescribe helpers en `/usr/local/sbin/infraops-*` sin comprobar si ya existían o estaban personalizados.
2. Sobrescribe `/etc/sudoers.d/infraops-managed-<usuario>` sin detectar si ya existía un archivo previo con ese nombre.
3. Valida el fragmento con `visudo -cf <tmp>` pero no valida el árbol completo de `sudoers` antes/después de publicarlo.
4. No guarda backup ni ofrece rollback real de helpers, `sudoers` ni contexto SELinux.
5. Introduce reglas `NOPASSWD` con comodines de argumentos para binarios del sistema (`systemctl`, `useradd`, `apt-get`, `dnf`, `firewall-cmd`, etc.), no solo para helpers. Eso amplía privilegios más allá de las operaciones controladas de InfraOps.
6. El estado aplicado solo comprueba el hash del bundle en un marcador; no verifica que los archivos instalados ni el `sudoers` sigan coincidiendo, ni detecta cambios manuales.

**Recomendación:** antes de usar la automatización masiva, aplicar una versión endurecida del bootstrap con:

- rutas versionadas por hash para helpers;
- archivo `sudoers` único, nunca sobrescrito si no es propiedad de InfraOps;
- preflight que muestre el diff y el `sudo -l` efectivo;
- backup atómico, validación completa con `visudo -c` y rollback;
- bloqueo por servidor (`flock`);
- verificación de hashes de todos los archivos instalados;
- reducción progresiva de reglas `sudoers` directas a favor de helpers con acciones allowlist (sin `systemctl *`, `useradd *`, etc.);
- alternativa a medio plazo: agente root saliente con canal autenticado, sin modificar `sudoers` en el servidor gestionado.

---

## 2. Situación actual: qué hace el bootstrap

### 2.1 Flujo actual

1. En el servidor gestionado se instala una sola vez `infraops-bootstrap-helper` y una regla `sudoers` para ejecutarlo.
2. El operador/agente solicita `linux.bootstrap.profile.apply` con perfil `helpers` o `base`.
3. La operación requiere 2 aprobaciones (`change_critical`, sin rollback).
4. El backend ejecuta por SSH:

```bash
sudo -n /usr/local/sbin/infraops-bootstrap-helper apply helpers <usuario>
```

5. El helper:
   - decodifica los helpers embebidos en base64;
   - los instala con `install -m 0755 -o root -g root` en `/usr/local/sbin/`;
   - genera un archivo `sudoers` temporal con reglas para helpers y comandos del sistema;
   - valida el temporal con `visudo -cf`;
   - lo instala como `/etc/sudoers.d/infraops-managed-<usuario>` con modo `0440`;
   - escribe `/var/lib/infraops/bootstrap-<perfil>-<usuario>.version` con el hash del bundle.

### 2.2 Contenido actual de reglas `sudoers`

El generador actual (`scripts/generate-bootstrap-helper.mjs`) emite reglas con comodines para:

- todos los helpers embebidos (`/usr/local/sbin/infraops-* *`);
- `/usr/local/sbin/infraops-bootstrap-helper *`;
- `/usr/sbin/sshd -T`, `/usr/sbin/sshd -t`;
- `systemctl start/stop/restart/reload/enable/disable/mask/unmask *`;
- `sysctl -w *`;
- `apt-get -y install|remove|clean|--only-upgrade install *`;
- `dnf`/`yum` install/remove/clean/upgrade security;
- `zypper` install/remove/clean/patch security;
- `useradd`, `userdel`, `usermod -s`, `passwd -S|-l|-u`, `groupadd`, `groupdel`, `gpasswd -a|-d *`;
- `firewall-cmd --state|--list-all|--permanent ...`;
- `ufw status|allow|delete allow`;
- `nginx -t`, `httpd -t`, `apache2ctl configtest`, `haproxy -c ...`, `caddy validate ...`.

Aunque las operaciones del backend validan parámetros, **el `sudoers` por sí solo permite al usuario SSH ejecutar esos binarios directamente sin pasar por InfraOps**. En un servidor donde ese usuario antes tenía privilegios limitados, esto puede ampliar la superficie de ataque.

---

## 3. Riesgos identificados

| # | Severidad | Riesgo | Causa actual | Impacto posible |
| --- | --- | --- | --- | --- |
| 1 | Alta | Sobrescritura de helpers personalizados | `install -m 0755 ... /usr/local/sbin/$name` sin comprobar existencia ni propietario | Se pierde una versión local de `infraops-*` o se rompe una integración existente |
| 2 | Alta | Sobrescritura de `sudoers` existente | `install -m 0440 ... /etc/sudoers.d/infraops-managed-<usuario>` sin backup ni marca de propiedad | Se borran reglas previas con el mismo nombre y se pierde acceso o auditoría |
| 3 | Alta | Validación parcial de `sudoers` | `visudo -cf "$tmp"` valida solo el fragmento temporal, no el árbol completo | El `sudoers` efectivo puede quedar inválido por conflicto con otros archivos; sudo deja de funcionar para todos |
| 4 | Alta | Ampliación de privilegios por comodines directos | Reglas `NOPASSWD` para `systemctl *`, `useradd *`, `apt-get *`, etc. | El usuario SSH puede operar fuera del catálogo y de la auditoría de InfraOps |
| 5 | Alta | Sin rollback ante fallo | Operación `supportsRollback: false`; no hay copia de helpers, sudoers ni contexto SELinux | Un fallo deja helpers/sudoers inconsistentes sin restauración automática |
| 6 | Media | Colisión de nombres de archivo | Nombre fijo `infraops-managed-<usuario>` y helper en `/usr/local/sbin/<nombre>` | Difícil distinguir archivos de InfraOps de archivos administrados por el cliente |
| 7 | Media | Deriva (drift) no detectada | `state` solo compara el hash del marcador con el bundle | Cambios manuales en helpers/sudoers no se detectan; no se sabe si el servidor sigue gestionado |
| 8 | Media | Sin bloqueo de concurrencia | Dos operaciones o ejecuciones manuales simultáneas pueden escribir a la vez | Archivos parciales, `sudoers` corrupto, marcador incorrecto |
| 9 | Media | `visudo` no es suficiente para semántica | `visudo -c` valida sintaxis, pero no detecta reglas que amplían privilegios ni conflictos de orden | Política efectiva distinta de la esperada; requiere auditoría semántica adicional |
| 10 | Media | Dependencia de binarios/versiones | Rutas detectadas al momento de generar (`command -v ...`) | Si el paquete se instala/mueve después, la regla apunta a binario inexistente o ruta distinta |
| 11 | Media | Permisos/contexto SELinux | `install` copia archivo sin `restorecon` en RHEL/Rocky | Podría quedar contexto incorrecto si el destino lo requiere |
| 12 | Baja | Exposición de helpers root | Helpers aceptan argumentos por wildcard `*`; la seguridad depende del parseo interno de cada helper | Un bug de validación en un helper sería ejecución root directa |
| 13 | Baja | Secretos en procesos/registros | Argumentos de algunos helpers pueden contener rutas o claves codificadas | Aunque se redactan en InfraOps, conviene minimizar argumentos largos/sensibles |

---

## 4. Opciones de solución

### Opción A — Bootstrap endurecido sobre `sudoers` (recomendada a corto plazo)

Mantener el modelo actual de helpers + `sudoers`, pero hacerlo seguro:

1. **No sobrescribir nada que no sea propio de InfraOps**:
   - cada archivo instalado lleva una cabecera/firma `# INFRAOPS MANAGED` y metadatos en `/var/lib/infraops/state/`;
   - si un helper o `sudoers.d` existente no tiene la marca o su hash no coincide con el último estado registrado, el preflight falla y muestra el conflicto.
2. **Instalación versionada**:
   - helpers en `/usr/local/lib/infraops/helpers/<hash>/<nombre>`;
   - `/usr/local/sbin/infraops-<nombre>` solo como symlink a la versión actual si no existe un archivo ajeno; si existe, abortar.
3. **`sudoers` gestionado con nombre único e histórico**:
   - archivo `/etc/sudoers.d/90-infraops-<hostname>-<usuario>.conf` (nombre sin `.` final ni `~`);
   - escribir nuevo archivo temporal, validar con `visudo -c` (árbol completo) y `sudo -l -U <usuario>` antes de publicar;
   - backup del archivo anterior en `/var/lib/infraops/backups/sudoers/<timestamp>` y restauración automática si `visudo -c` o `sudo -l` fallan.
4. **Snapshot y rollback**:
   - snapshot de `/usr/local/sbin/infraops-*`, `/etc/sudoers.d/*`, `/var/lib/infraops/` y contexto SELinux antes de cambiar;
   - operación con `supportsRollback: true`; si falla la verificación, restaura archivos, permisos y `restorecon`.
5. **Bloqueo y atomicidad**:
   - `flock -n /run/infraops-bootstrap-<usuario>.lock` para impedir concurrencia;
   - `mktemp` + `install`/`rename` atómico, nunca escribir directamente sobre archivos activos;
   - permisos `0440 root:root` en sudoers y `0755 root:root` en helpers.
6. **Reducir privilegios directos**:
   - en la fase 1, mantener la allowlist de helpers y documentar que los comandos directos (`systemctl`, `apt-get`, etc.) son necesarios para operaciones existentes;
   - en la fase 2, mover esas operaciones a helpers de acciones allowlist (`infraops-service-helper`, `infraops-package-helper`, `infraops-access-helper`) y dejar el `sudoers` solo con líneas `/usr/local/sbin/infraops-*-helper *`. Así el usuario SSH no puede ejecutar `useradd`/`systemctl`/`apt-get` sino a través de helpers validados y auditados.
7. **Detección de deriva**:
   - `state` verifica hashes de helpers instalados, sudoers gestionado, propietario/permisos y marcador;
   - si hay drift, `pending` y el preflight lo informa antes de aplicar; no se sobrescribe sin aprobación.
8. **Preflight con diff y política efectiva**:
   - antes de aprobar, mostrar en el plan: archivos nuevos/modificados/eliminados, diff de sudoers, salida de `sudo -l -U <usuario>`, hashes y rollback disponible.

**Ventajas:** compatible con el modelo actual de operaciones, helpers y conector SSH; se puede implementar incrementalmente; fácil de auditar.  
**Desventajas:** sigue existiendo un `sudoers` local y un helper ejecutable como root; requiere disciplina de validación y auditoría.

### Opción B — Clave SSH con `forced command` (sin tocar `sudoers` del cliente, a medio plazo)

Crear una cuenta/clave dedicada para InfraOps con `authorized_keys` restringido:

```text
restrict,from="192.168.243.130",command="/usr/local/sbin/infraops-forced-command" ssh-ed25519 AAAA...
```

El comando forzado lee `$SSH_ORIGINAL_COMMAND`, valida que sea una operación allowlist y ejecuta el helper correspondiente como root (si la cuenta es root con login restringido) o mediante un servicio local.

- **Ventajas:** no se modifica `/etc/sudoers`; el acceso queda limitado a un único punto de entrada; fácil de revocar (borrar una línea de `authorized_keys`).
- **Desventajas:** requiere adaptar el conector SSH para que todo el tráfico pase por el protocolo del comando forzado; una clave root forzada sigue siendo crítica; no sirve para inventarios/archivos si no se implementan acciones en el protocolo.

### Opción C — Agente root saliente con canal autenticado (mejor a largo plazo, sin `sudoers`)

Un servicio `infraops-agent` corre como root (o con un helper privilegiado mínimo) en el servidor gestionado y abre una conexión saliente autenticada (mTLS/HTTPS/WebSocket) hacia InfraOps.

- El backend envía solicitudes firmadas/versionadas de acciones allowlist.
- El agente ejecuta localmente, devuelve resultado y auditoría; no hay `sudoers`, no hay shell SSH entrante ni saliente, no hay comodines.
- La inscripción usa token de un solo uso + aprobación; el perfil se distribuye como manifiesto firmado.
- **Ventajas:** máxima seguridad y control; sirve para Linux y Windows; no depende del `sudoers` del cliente.
- **Desventajas:** mayor desarrollo (nuevo conector, autenticación, cola de trabajos, agente multiplataforma, actualizaciones firmadas). Es la evolución natural después de estabilizar la opción A.

### Opción D — No automatizar privilegios; solo lectura automática + cambios manuales aprobados

Mantener inventarios/diagnóstico automáticos sin root y dejar la configuración privilegiada como procedimiento manual revisado.

- **Ventajas:** riesgo mínimo de romper `sudoers`/servicios.
- **Desventajas:** no cumple el objetivo de automatización; mucha carga operativa.

---

## 5. Diseño seguro detallado para la opción A

### 5.1 Estructura de archivos propuesta

```text
/usr/local/lib/infraops/helpers/<bundle_hash>/infraops-*-helper
/usr/local/sbin/infraops-<nombre>          -> symlink solo si es propiedad de InfraOps
/etc/sudoers.d/90-infraops-<hostname>-<user>.conf
/var/lib/infraops/state/bootstrap-<user>.json
/var/lib/infraops/backups/<timestamp>/...
```

### 5.2 Algoritmo de aplicación atómica

1. Validar usuario (`UID >= 1000`, no root, no cuenta del conector si aplica) y perfil allowlist.
2. Adquirir `flock` exclusivo.
3. Calcular hashes del bundle y de cada helper.
4. Comprobar que:
   - no existen helpers ajenos con el mismo nombre en `/usr/local/sbin`;
   - el `sudoers` destino existe solo si fue creado por InfraOps (cabecera + hash en estado);
   - no hay archivos `sudoers` temporales huérfanos.
5. Crear backup atómico de helpers actuales, sudoers y metadatos.
6. Instalar helpers en directorio versionado; crear/actualizar symlinks solo si son nuestros.
7. Generar sudoers temporal en `/etc/sudoers.d/.90-infraops-<...>.tmp` (mismo filesystem), `chmod 0440`, `chown root:root`.
8. Ejecutar `visudo -c` (árbol completo) y `visudo -cf <tmp>`.
9. Renombrar atómicamente el temporal al destino definitivo.
10. Ejecutar `visudo -c` de nuevo y `sudo -l -U <usuario>` para verificar que la política efectiva es la esperada.
11. Ejecutar `restorecon -RF` en directorios/archivos si SELinux está activo.
12. Calcular hashes finales y escribir `state` JSON con:
    - hash del bundle, hashes de cada helper, hash del sudoers, fecha, usuario, perfil, versión;
    - backup asociado.
13. Si cualquier paso falla: restaurar backup, `visudo -c`, `restorecon`, liberar lock y devolver error.

### 5.3 Reglas de `sudoers` seguras

- Una línea por helper con ruta exacta; nunca rutas con comodines.
- Argumentos: si el helper valida todo, `*` es aceptable, pero documentar que el contrato de seguridad vive en el helper; mejor aún, usar verbos fijos (`state|apply|restore`) y validar dentro.
- Evitar conceder `systemctl *`, `useradd *`, `apt-get *`, `firewall-cmd *` directamente al usuario SSH; sustituir por helpers específicos con acciones acotadas.
- No incluir `ALL=(ALL) NOPASSWD: ALL` ni alias amplios.
- No depender del orden de archivos en `/etc/sudoers.d`: usar prefijo único y verificar política efectiva con `sudo -l -U <usuario>`.
- Preservar reglas existentes del cliente: nunca editar `/etc/sudoers` ni archivos ajenos; solo crear/actualizar nuestro archivo gestionado.

### 5.4 Preflight y aprobación

La operación debe mostrar antes de aprobar:

- archivos que se crearán, modificarán o eliminarán (diff);
- si hay conflictos de nombres o archivos ajenos;
- reglas `sudoers` exactas que se añadirán;
- salida de `sudo -l -U <usuario>` actual vs prevista;
- si existe backup y cómo se ejecuta el rollback;
- advertencias si el servidor ya tiene reglas `NOPASSWD` propias o helpers con nombres InfraOps.

### 5.5 Pruebas mínimas requeridas

1. Servidor limpio: aplicar `helpers`, verificar archivos, `visudo -c`, `sudo -l -U`, ejecutar operaciones reales y rollback simulado.
2. Servidor con `/usr/local/sbin/infraops-network-helper` propio editado: el bootstrap debe rechazar sobrescribir y mostrar conflicto.
3. Servidor con `/etc/sudoers.d/90-infraops-...conf` previo: no sobrescribir sin marca/hash; conflicto explícito.
4. Servidor con `sudoers` inválido preexistente: `visudo -c` falla y no se publica nada; se restaura estado.
5. Fallo inducido después de instalar helpers antes de publicar sudoers: rollback deja todo como estaba.
6. Ejecución concurrente de dos aprobaciones: solo una obtiene el lock; la otra falla sin efectos.
7. Verificación de que el usuario SSH no puede ejecutar comandos fuera de los helpers permitidos (fase 2).
8. SELinux enforcing: contexto correcto de archivos en `/usr/local/sbin` y `/etc/sudoers.d`.

### 5.6 Fases de implementación recomendadas

| Fase | Cambio | Riesgo reducido |
| --- | --- | --- |
| 1 | Check de conflictos, backups, `visudo -c` completo, lock, rollback, state con hashes, diff en preflight | Pérdida de archivos, sudoers inválido, deriva, sin retorno |
| 2 | Mover `systemctl`/paquetes/usuarios/firewall a helpers con acciones allowlist; sudoers solo con helpers | Ampliación de privilegios por comodines directos |
| 3 | Opción B/C (forced command o agente root saliente) para eliminar `sudoers` del servidor | Superficie root/sudoers local |
| 4 | Inscripción automática con token + aprobación para Linux y Windows | Trabajo manual y errores de configuración |

---

## 6. Decisión recomendada

1. **Ahora:** no usar `linux.bootstrap.profile.apply` sobre servidores existentes con configuración propia hasta aplicar la opción A (fase 1 como mínimo).
2. **Corto plazo:** implementar fase 1 + preflight con diff/conflictos y rollback; validar en Rocky, Debian y Ubuntu antes de habilitar `base` en producción.
3. **Medio plazo:** fase 2 (mover comandos directos a helpers validados) y luego evaluar agente saliente root (opción C) para eliminar `sudoers`.
4. **Gobierno:** mantener aprobación humana obligatoria (2 aprobadores en críticas), auditoría con hashes y prohibición de sobrescribir archivos no gestionados por InfraOps.

---

## 7. Restricciones que no se deben perder

- Nada de secretos, contraseñas, tokens ni claves privadas en planes, resultados, logs o auditoría.
- El agente/operación nunca debe ejecutar shell libre; solo acciones allowlist.
- Los archivos de clientes fuera de `/var/lib/infraops` y los archivos gestionados por InfraOps no se tocan sin marca/hash y backup.
- Las aprobaciones deben registrar actor, fecha, ticket, justificación, hashes y diff.


## 8. Estado de implementación (2026-12-31)

La Opción A quedó implementada en la rama `feature/cobertura-empresarial`:

- Fase 1: conflictos, backup atómico, rollback automático/explícito, `visudo -c` completo, `sudo -l -U`, `flock`, hashes individuales, estado/marcadores por perfil, deriva y migración controlada de archivos legados.
- Fase 2: `sudoers` generado únicamente con reglas de helpers; comandos directos migrados a `infraops-service-helper`, `infraops-sysctl-helper`, `infraops-package-helper`, `infraops-ssh-helper`, `infraops-firewall-helper`, `infraops-web-config-helper` e `infraops-access-helper` ampliado.
- Operación actualizada: `linux.bootstrap.profile.apply` con `supportsRollback: true` y rechazo de conflictos en preflight.
- Guía de uso y validación: `docs/guias/GUIA_BOOTSTRAP_SEGURO_SUDOERS.md`.
- Pendiente: validación en vivo en Rocky/Debian/Ubuntu con aprobaciones manuales y prueba de rollback/conflicto en laboratorio.
