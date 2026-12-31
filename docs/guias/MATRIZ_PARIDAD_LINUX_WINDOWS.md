# Matriz de paridad Linux / Windows (Subplan 03)

Esta matriz resume la cobertura operativa y las diferencias justificadas entre Linux (SSH) y Windows (WinRM).

| Dominio | Linux | Windows | Diferencia / pendiente |
| --- | --- | --- | --- |
| Inventario y salud | `servers.health`, `servers.system_info`, `servers.network_info`, `servers.linux_system_inventory`, `servers.linux_network_inventory`, `servers.linux_storage_inventory`, `servers.linux_security_inventory`, `servers.linux_log_inventory`, `servers.linux_backup_inventory`, `servers.linux_hardening_inventory` | `servers.windows_details`, `servers.windows_features`, `servers.windows_volumes`, `servers.windows_hotfixes`, `servers.windows_firewall_policy`, `servers.windows_vss`, `servers.windows_sessions`, `servers.windows_network_profiles`, `servers.windows_local_users`, `servers.windows_update_compliance`, `servers.windows_disks`, `servers.windows_disk_quotas`, `servers.windows_certificates` | Inventarios específicos del SO; ambos devuelven `supported=false` en el otro conector. |
| Servicios / systemd / tareas | `linux.systemd.unit.set_enabled/set_active/set_masked`, cron (`linux.cron.job.set`) | `windows.service.control`, `windows.scheduled_task.*` | Timers/sockets systemd no existen en Windows; Task Scheduler no existe en Linux. |
| Paquetes / parches | `linux.package.*` (`apt`/`dnf`/`yum`/`zypper`) + `servers.pending_updates` | `windows.update.*`, `servers.pending_updates` | Linux usa gestor detectado; Windows usa `Microsoft.Update.Session`. |
| Firewall | `linux.firewall.port.allow/remove` (`ufw`/`firewalld`) | `windows.firewall.*` (perfiles, reglas, logging) | Linux opera puertos; Windows opera reglas/perfiles completos. |
| Acceso / identidad | usuarios/grupos/SSH/`authorized_keys`/sudoers plantillas | usuarios locales, grupos, RDP, IIS | Sin Active Directory/LDAP (Subplan 08); sudoers Linux por plantillas, Windows por SID. |
| Red | inventario, DNS (`systemd-resolved` o NetworkManager), rutas runtime, netplan con rollback/confirmación | perfiles de red, proxy, `windows.network_probe` | Linux netplan cubre VLAN/bond/bridge; DNS validado con `systemd-resolved` y NetworkManager (`nmcli` en Rocky Linux 10); operaciones de configuración `ifcfg`/`ifupdown` y topología NetworkManager pendientes. Inventario validado en Ubuntu 26.04, Debian 13 y Rocky 10.3. |
| Almacenamiento | inventario, LVM LV/snapshot, fstab/montaje, `mkfs`, expansión online | volúmenes, cuotas, extensión, discos, restore point | Operaciones Linux usan helper root versionado y validan `findmnt`/`/sys/module`; Windows usa CIM/PowerShell. |
| Seguridad del host | SELinux/AppArmor, `linux.file.acl.*`, hardening (SUID, PAM, login.defs) | `windows.firewall_policy`, BitLocker, certificados, hardening vía inventarios | SELinux/AppArmor no aplican en Windows; ACL POSIX y Windows ACL tienen modelos distintos. |
| Archivos / shares | explorador SFTP/SSH, ACL POSIX, NFS/Samba | explorador WinRM/SMB, shares SMB, ACL Windows | Linux usa helper root para ACL/NFS/Samba; Windows usa SMB/ACL nativos. |
| Logs / diagnóstico | `log_sources`, `tail_log`, `search_logs` (journald/files), `linux.logs.journald.retention.set` | `log_sources`, `tail_log`, `search_logs` (event logs), exportación de eventos | Windows usa Event Log; Linux journald/archivos y retención configurable. |
| Energía / retorno | `linux.power.schedule/cancel`, `servers.reboot_verification` | `windows.power.control`, `servers.reboot_verification` | Ambos requieren aprobaciones y verifican arranque; Linux usa timer transitorio systemd. |
| Backups / scripts | `linux.backup.create/remove/verify`, inventario de backups; runbooks versionados Linux y Windows | `windows.restore_point.create`, runbooks y PowerShell aprobado firmado | Linux backup tar.gz local con SHA-256 y verificación de restauración en entorno temporal aislado; Windows restore point y scripts PowerShell firmados. |
| Multi-distro / CI | Ubuntu 26.04 y Debian 13 validados en vivo; Rocky/Alma/SUSE con detección `apt/dnf/yum/zypper`, `ufw/firewalld` y fixtures | Windows Server validado por WinRM/TLS | Debian 13 validado en operaciones de logs, backups, paquetes, systemd/cron/kernel, usuarios/grupos, AppArmor y SSH; Rocky/Alma/SUSE y firewall activo en Debian quedan pendientes de ejecución real. |

## Controles comunes

- Todas las operaciones están enumeradas en el catálogo, validadas con Zod, requieren aprobación de otra persona cuando cambian estado y se auditan con cadena SHA-256.
- Las operaciones destructivas o críticas usan `change_critical` (2 aprobaciones), `maxAttempts: 1` y verificación posterior; los helpers root están versionados en `installer/helpers/` y limitados por `sudoers`.
- El canal de tiempo real `/api/events` y la terminal `/api/terminal` usan sesión humana, origen exacto y filtros de permisos/alcance.
- Los secretos (contraseñas, tokens, llaves privadas, PFX) nunca se devuelven, registran ni incluyen en eventos/auditoría.
