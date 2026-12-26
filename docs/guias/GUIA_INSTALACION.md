# Guía — Ubicaciones y convenciones de instalación

Esta guía fija dónde se instala InfraOps y dónde guarda sus datos, para los dos modelos de instalación (global y por usuario) y por sistema operativo. Es el resultado de la fase de investigación previa al instalador.

**Alcance**: Linux (servidor) y Windows. **macOS queda fuera** (no es servidor).

## Principios

- **Dos ubicaciones separadas**: el código/ejecutable (instalación) y los datos de ejecución (configuración, secretos, certificados, base de datos).
- **Rutas por convención y variables de entorno**, nunca por nombres de carpeta traducidos. Así las rutas son **independientes del idioma** del sistema (Linux en inglés/chino/francés, Windows no inglés, etc.).
- **Un solo directorio de datos** (config + certificados + base de datos) para simplificar la operación sin código.

## Matriz de ubicaciones

| Plataforma | Modelo | Instalación (binarios) | Datos de ejecución (runtime) |
| --- | --- | --- | --- |
| Linux | Global | `/opt/infraops` | `/var/opt/infraops` |
| Linux | Por usuario | `~/.local/opt/infraops` | `~/.local/share/infraops` (o `$XDG_DATA_HOME/infraops`) |
| Windows | Global | `%ProgramFiles%\InfraOps` | `%ProgramData%\InfraOps` |
| Windows | Por usuario | `%LOCALAPPDATA%\Programs\InfraOps` | `%LOCALAPPDATA%\InfraOps` |
| macOS | Global | `/Applications/InfraOps.app` | `/Library/Application Support/InfraOps` |
| macOS | Por usuario | `~/Applications/InfraOps.app` | `~/Library/Application Support/InfraOps` |

Notas:

- Linux sigue **FHS**: `/opt/<paquete>` para software autocontenido de terceros, `/var/opt/<paquete>` para datos variables y `/etc/opt/<paquete>` para configuración. Para no fragmentar, usamos `/var/opt/infraops` como único directorio de datos (config + certs + DB).
- Por usuario sigue **XDG Base Directory**: `$XDG_DATA_HOME` (por defecto `~/.local/share`) para datos.
- Windows sigue **Known Folders**: `%ProgramFiles%` para binarios, `%ProgramData%` para datos compartidos por máquina y `%LOCALAPPDATA%` para datos por usuario (no itinerantes, ideal para la base de datos y certificados).
- En Windows los binarios por usuario van en `%LOCALAPPDATA%\Programs\InfraOps` (patrón de "instalar sin administrador", igual que VS Code), y los datos en `%LOCALAPPDATA%\InfraOps`.

## Cómo lo implementa la aplicación

- `backend/src/runtime/runtime-dir.ts` resuelve el **directorio de datos** con esta prioridad:
  1. `INFRAOPS_RUNTIME_DIR` (explícito, lo fija el instalador en instalaciones globales).
  2. Por usuario según la plataforma (XDG en Linux, `Application Support` en macOS, `%LOCALAPPDATA%` en Windows).
- En instalaciones **globales**, el instalador fija `INFRAOPS_RUNTIME_DIR` a `/var/opt/infraops`, `%ProgramData%\InfraOps` o `/Library/Application Support/InfraOps`.

## Elevación de permisos

- **Global**: requiere permisos de administrador (`sudo` en Linux, UAC en Windows).
- **Por usuario**: no requiere permisos.
- El instalador pedirá elevación solo en el modo global.

## Independencia del idioma

Las rutas se obtienen de variables de entorno y convenciones (`HOME`, `XDG_DATA_HOME`, `APPDATA`/`LOCALAPPDATA`/`PROGRAMDATA`/`ProgramFiles`) y del FHS. No se asumen nombres traducidos de carpetas (`Usuarios`, `Archivos de programa`, etc.), por lo que la instalación funciona igual en cualquier idioma del sistema.

## Pendiente para el instalador (Fase 6)

- Copiar el "runtime portable" a la ruta de instalación correspondiente al modelo elegido.
- **Mostrar la ruta de instalación por defecto y permitir cambiarla con un selector de carpeta ("Examinar")**, como VSCode: en Windows con la página de directorio del instalador (Inno/NSIS), en Linux con `zenity`/`kdialog` o una GUI Electron. Los datos siguen la convención (no se cambian aquí).
- Fijar `INFRAOPS_RUNTIME_DIR` en instalaciones globales.
- Crear el acceso directo / `systemd` unit / atajo según el modelo.
- Manejar la elevación (UAC / `sudo`).
- Decidir la tecnología del instalador (nativo por SO vs Electron) con un spike.

## Windows Server

Contemplado por diseño, pendiente de prueba real:

- Compatible con Windows Server 2016/2019/2022 y Server Core: el instalador es PowerShell 5.1+ (`install.ps1`), no depende de GUI ni de navegador.
- En **Server Core** no hay navegador de escritorio: `start.bat` muestra la URL para abrir el asistente y el panel desde otro equipo por la IP del servidor.
- Rutas: global `%ProgramFiles%\InfraOps` / `%ProgramData%\InfraOps` (requiere UAC/Administrador); por usuario `%LOCALAPPDATA%\Programs\InfraOps` / `%LOCALAPPDATA%\InfraOps` (sin permisos de administrador).
- Los accesos directos de escritorio se omiten si no hay escritorio.

## Validación

- [x] `runtime-dir.ts` resuelve por usuario según XDG/Windows y respeta `INFRAOPS_RUNTIME_DIR`.
- [x] Pruebas del directorio por defecto y del override (`runtime-dir.test.mjs`).
- [x] **Linux (Ubuntu Server):** instalación por usuario con base de datos externa, asistente por LAN, HTTPS autofirmado y login local correctos.
- [x] **Windows Server 2022** (modo usuario, PostgreSQL embebido): instalación con `robocopy`, ejecución como usuario estándar, asistente, HTTPS, login local, salud y servicios por WinRM/TLS, y consumo del MCP desde OpenCode.
- [ ] Linux: instalación global (`/opt/infraops` + `/var/opt/infraops` con `sudo`) y prueba en Debian Server (pendiente, misma ruta `install.sh`).
- [ ] Windows 10/11 y modo global en Windows Server (pendiente).
- [ ] Servicio del sistema real (PM2/servicio/nginx) — plan posterior.
