# Agente de salida para gestionar servidores sin SSH entrante

Este mecanismo permite que InfraOps gestione un servidor Linux **sin abrir SSH entrante** en el servidor gestionado. El servidor inicia una conexión SSH saliente hacia InfraOps y publica un túnel inverso restringido en `127.0.0.1:<puerto>` del host de InfraOps; el conector SSH existente se conecta a ese puerto local como si fuera un servidor SSH normal.

## Componentes versionados

- `installer/agent/infraops-agent`: proceso `ssh -N -T` que mantiene el túnel inverso `127.0.0.1:<tunnel-port>:127.0.0.1:22` con `ExitOnForwardFailure`, keepalive y `known_hosts` propio.
- `installer/agent/infraops-agent.service`: unidad systemd con reinicio automático y usuario `infraops-agent`.
- `installer/agent/install-agent.sh`: instala usuario, clave ed25519, script, configuración `/etc/infraops-agent.conf` y servicio en el servidor gestionado.

## 1. Autorizar el agente en el host InfraOps

En el servidor donde corre InfraOps (por ejemplo `.130`), como root/sudo:

```bash
sudo useradd --system --create-home --home-dir /var/lib/infraops-agent --shell /usr/sbin/nologin infraops-agent
sudo install -d -m 0700 -o infraops-agent -g infraops-agent /var/lib/infraops-agent/.ssh
```

Añade la clave pública que genera el paso 2 en `/var/lib/infraops-agent/.ssh/authorized_keys` con restricciones (sin shell, solo reenvío del puerto local indicado):

```text
restrict,port-forwarding,permitlisten="127.0.0.1:22022" ssh-ed25519 AAAA... infraops-agent@servidor
```

```bash
sudo chown infraops-agent:infraops-agent /var/lib/infraops-agent/.ssh/authorized_keys
sudo chmod 0600 /var/lib/infraops-agent/.ssh/authorized_keys
sudo sshd -T | grep -Ei 'allowtcpforwarding|gatewayports'
```

`allowtcpforwarding` debe permitir reenvío (`yes` o `remote`/`local`). El agente se conecta como `infraops-agent` y no puede ejecutar comandos ni abrir otros puertos.

## 2. Instalar el agente en el servidor gestionado

En el servidor gestionado (Rocky, Debian, Ubuntu...), con el repositorio actualizado:

```bash
cd ~/infraops-mcp && git pull --ff-only
sudo ./installer/agent/install-agent.sh 192.168.243.130 infraops-agent 22022 22 22
```

El último argumento es el puerto SSH local del servidor gestionado (normalmente `22`). El instalador:

1. crea el usuario de sistema `infraops-agent`;
2. genera `/var/lib/infraops-agent/.ssh/id_ed25519_infraops`;
3. escribe `/etc/infraops-agent.conf` (0640 root:infraops-agent);
4. instala `/usr/local/bin/infraops-agent` y `infraops-agent.service`;
5. arranca el servicio y muestra la clave pública.

Autoriza esa clave en el paso 1 y reinicia el agente si ya estaba arrancado:

```bash
sudo systemctl restart infraops-agent
```

En el host InfraOps comprueba el túnel:

```bash
ss -ltnp | grep ':22022'
```

Debe aparecer `127.0.0.1:22022` escuchando en `sshd`.

## 3. Registrar el servidor en InfraOps

En el panel, añade un servidor SSH con:

- **Host:** `127.0.0.1` (el host de InfraOps)
- **Puerto:** `22022`
- **Usuario y credenciales:** las del usuario SSH real del servidor gestionado (el túnel termina en su `localhost:22`)
- **Fingerprint:** la huella SSH del servidor gestionado (la misma que usaría una conexión directa)

A partir de ahí todas las operaciones, inventarios y archivos usan el conector SSH normal sin que el servidor gestionado acepte conexiones SSH entrantes.

## 4. Prueba sin SSH entrante

Si el firewall del servidor gestionado permite SSH, bloquea temporalmente el acceso directo desde InfraOps manteniendo el túnel (el túnel entra por `127.0.0.1` del propio servidor):

```bash
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.168.243.130" port port="22" protocol="tcp" reject'
sudo firewall-cmd --reload
```

- El servidor registrado por su IP directa debe fallar.
- El servidor registrado por `127.0.0.1:22022` debe seguir respondiendo (`servers.health`, inventarios y operaciones).

Para retirar el bloqueo:

```bash
sudo firewall-cmd --permanent --remove-rich-rule='rule family="ipv4" source address="192.168.243.130" port port="22" protocol="tcp" reject'
sudo firewall-cmd --reload
```

## Seguridad y límites

- La clave del agente solo se autoriza para `port-forwarding` y `permitlisten` en el puerto local concreto; no permite shell.
- El túnel escucha solo en `127.0.0.1` del host InfraOps (no expone el puerto a la red).
- El agente no requiere root en el servidor gestionado una vez instalado; el servicio corre como `infraops-agent`.
- El túnel no sustituye la verificación de huella SSH del servidor gestionado.
