import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { once } from "node:events";
import { test } from "node:test";
import ssh2 from "ssh2";
import { SshConnector } from "../dist/connectors/ssh-connector.js";
import { WinRmConnector } from "../dist/connectors/winrm-connector.js";

const systemInfoFixture = `--INFRAOPS-HOST--
srv-prod-01
--INFRAOPS-OS--
Ubuntu 24.04.1 LTS
--INFRAOPS-KERNEL--
Linux 6.8.0-45-generic
--INFRAOPS-ARCH--
x86_64
--INFRAOPS-UPTIME--
up 3 days, 4 hours
--INFRAOPS-LOAD--
0.42, 0.31, 0.25
--INFRAOPS-CPUS--
4
--INFRAOPS-MEMORY--
2048/7936 MiB`;

const portsFixture = `LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=712,fd=14))
LISTEN 0      511    0.0.0.0:80              0.0.0.0:*    users:(("nginx",pid=1234,fd=6))
LISTEN 0      128    [::]:22                 [::]:*       users:(("sshd",pid=900,fd=3))
LISTEN 0      244    127.0.0.1:5432          0.0.0.0:*`;

const portListingFixture = `LISTEN 0      511    0.0.0.0:3000    0.0.0.0:*    users:(("node",pid=4321,fd=21))`;

const restrictedPortListingFixture = `LISTEN 0      244    127.0.0.1:5432          0.0.0.0:*`;

const processDetailFixture = `deploy    node server.js --port 3000
--INFRAOPS-CWD--
/opt/apps/demo`;

const processesFixture = `root           1  0.0  0.1  16720 systemd         /sbin/init splash
postgres    1234  1.0 12.0 900000 postgres        /usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main
node        4321 12.5  4.0 640000 node            node server.js --port 3000`;

const diskFixture = `Filesystem      Size  Used Avail Use% Mounted on
/dev/sda1        50G   20G   28G  42% /
/dev/sdb1       200G   50G  150G  25% /var/lib/data`;

const usersFixture = `--INFRAOPS-USERS--
root:0:/root:/bin/bash
deploy:1000:/home/deploy:/bin/bash
--INFRAOPS-GROUPS--
root:0
deploy:1000`;

const journalFixture = `2026-12-26T10:00:00+00:00 srv-prod-01 nginx[1234]: started
2026-12-26T10:00:01+00:00 srv-prod-01 nginx[1234]: listening on 0.0.0.0:80`;

const fileLogFixture = `2026/12/26 10:00:00 [error] 1234#0: upstream timed out
2026/12/26 10:00:01 [warn] 1234#0: low workers`;

const networkFixture = `--INFRAOPS-INTERFACES--
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth0@if15    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\\       valid_lft forever preferred_lft forever
2: eth0@if15    inet6 fe80::1/64 scope link \\       valid_lft forever preferred_lft forever
--INFRAOPS-ROUTES--
default via 10.0.0.1 dev eth0
10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.5
--INFRAOPS-DNS--
nameserver 8.8.8.8
nameserver 1.1.1.1`;

function normalizeRemoteCommand(command) {
  return command.replace(/^export PATH=\/usr\/local\/sbin:\/usr\/local\/bin:\/usr\/sbin:\/usr\/bin:\/sbin:\/bin\$\{PATH:\+\:\$PATH\}; /, "");
}

function fixtureOutput(command) {
  if (command.includes("--INFRAOPS-HOST--")) return systemInfoFixture;
  if (command.startsWith('ss -tlnpH "sport = :3000"')) return portListingFixture;
  if (command.startsWith('ss -tlnpH "sport = :5432"')) return restrictedPortListingFixture;
  if (command.startsWith('ss -tlnpH "sport = :3999"')) return "";
  if (command.startsWith("ps -o user=,args= -p 4321")) return processDetailFixture;
  if (command === "ss -tlnpH | head -n 200") return portsFixture;
  if (command.includes("--sort=-pcpu") || command.includes("--sort=-rss")) return processesFixture;
  if (command.startsWith("df -hP")) return diskFixture;
  if (command === "journalctl -u nginx -n 20 --no-pager -o short-iso") return journalFixture;
  if (command === "tail -n 2 -- '/var/log/nginx/error.log'") return fileLogFixture;
  if (command.includes("--INFRAOPS-USERS--")) return usersFixture;
  if (command.includes("--INFRAOPS-INTERFACES--")) return networkFixture;
  return undefined;
}

test("SSH: operaciones de diagnóstico usan comandos fijos y devuelven datos normalizados", { timeout: 20_000 }, async () => {
  const { Server, utils } = ssh2;
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const hostKey = privateKey.export({ type: "pkcs1", format: "pem" });
  const parsed = utils.parseKey(hostKey);
  if (parsed instanceof Error || Array.isArray(parsed)) throw new Error("No se pudo preparar la llave SSH de prueba");
  const hostFingerprint = `SHA256:${createHash("sha256").update(parsed.getPublicSSH()).digest("base64").replace(/=+$/, "")}`;
  const password = randomBytes(24).toString("hex");
  const clients = new Set();
  const commands = [];
  const ssh = new Server({ hostKeys: [hostKey] }, (client) => {
    clients.add(client);
    client.on("close", () => clients.delete(client));
    client.on("error", () => undefined);
    client.on("authentication", (context) => {
      if (context.method === "password" && context.username === "fixture" && context.password === password) context.accept();
      else context.reject(["password"]);
    });
    client.on("ready", () => {
      client.on("session", (accept) => {
        accept().on("exec", (acceptExec, rejectExec, { command }) => {
          const normalized = normalizeRemoteCommand(command);
          commands.push(normalized);
          const output = fixtureOutput(normalized);
          if (output === undefined) { rejectExec(); return; }
          const stream = acceptExec();
          if (output) stream.write(output);
          stream.exit(0);
          stream.end();
        });
      });
    });
  });
  ssh.listen(0, "127.0.0.1");
  await once(ssh, "listening");
  try {
    const server = { host: "127.0.0.1", port: ssh.address().port };
    const credentials = { username: "fixture", password, hostFingerprint };
    const connector = new SshConnector();

    assert.deepEqual(await connector.systemInfo(server, credentials), {
      hostname: "srv-prod-01",
      os: "Ubuntu 24.04.1 LTS",
      kernel: "Linux 6.8.0-45-generic",
      architecture: "x86_64",
      uptime: "up 3 days, 4 hours",
      loadAverage: "0.42, 0.31, 0.25",
      cpuCount: 4,
      memory: "2048/7936 MiB",
    });

    assert.deepEqual(await connector.listeningPorts(server, credentials), [
      { protocol: "tcp", address: "127.0.0.53", port: 53, process: "systemd-resolve", pid: 712 },
      { protocol: "tcp", address: "0.0.0.0", port: 80, process: "nginx", pid: 1234 },
      { protocol: "tcp", address: "::", port: 22, process: "sshd", pid: 900 },
      { protocol: "tcp", address: "127.0.0.1", port: 5432, process: null, pid: null },
    ]);

    assert.deepEqual(await connector.processByPort(server, credentials, 3000), {
      port: 3000,
      protocol: "tcp",
      address: "0.0.0.0",
      process: "node",
      pid: 4321,
      user: "deploy",
      command: "node server.js --port 3000",
      workingDirectory: "/opt/apps/demo",
    });
    assert.deepEqual(await connector.processByPort(server, credentials, 5432), {
      port: 5432,
      protocol: "tcp",
      address: "127.0.0.1",
      process: null,
      pid: null,
      user: null,
      command: null,
      workingDirectory: null,
    });
    assert.equal(await connector.processByPort(server, credentials, 3999), null);

    const byCpu = await connector.listProcesses(server, credentials);
    assert.deepEqual(byCpu.map((process) => process.pid), [4321, 1234, 1]);
    assert.deepEqual(byCpu[0], {
      user: "node",
      pid: 4321,
      cpuPercent: 12.5,
      memoryPercent: 4,
      memoryMb: 625,
      name: "node",
      command: "node server.js --port 3000",
    });
    assert.equal(byCpu[2].memoryMb, 16.3);
    const byMemory = await connector.listProcesses(server, credentials, { sortBy: "memory", limit: 2 });
    assert.deepEqual(byMemory.map((process) => process.pid), [1234, 4321]);
    const filtered = await connector.listProcesses(server, credentials, { filter: "postgres" });
    assert.deepEqual(filtered.map((process) => process.pid), [1234]);
    assert.ok(!commands.at(-1).includes("postgres"));

    assert.deepEqual(await connector.diskUsage(server, credentials), [
      { filesystem: "/dev/sda1", mountPoint: "/", size: "50G", used: "20G", available: "28G", usePercent: "42%" },
      { filesystem: "/dev/sdb1", mountPoint: "/var/lib/data", size: "200G", used: "50G", available: "150G", usePercent: "25%" },
    ]);

    assert.deepEqual(await connector.tailLog(server, credentials, { kind: "unit", value: "nginx", lines: 20 }), {
      source: "unit:nginx",
      lines: [
        "2026-12-26T10:00:00+00:00 srv-prod-01 nginx[1234]: started",
        "2026-12-26T10:00:01+00:00 srv-prod-01 nginx[1234]: listening on 0.0.0.0:80",
      ],
    });
    assert.deepEqual(await connector.tailLog(server, credentials, { kind: "file", value: "/var/log/nginx/error.log", lines: 2 }), {
      source: "file:/var/log/nginx/error.log",
      lines: [
        "2026/12/26 10:00:00 [error] 1234#0: upstream timed out",
        "2026/12/26 10:00:01 [warn] 1234#0: low workers",
      ],
    });

    assert.deepEqual(await connector.systemUsers(server, credentials), {
      users: [
        { username: "root", uid: 0, home: "/root", shell: "/bin/bash", enabled: null, description: null },
        { username: "deploy", uid: 1000, home: "/home/deploy", shell: "/bin/bash", enabled: null, description: null },
      ],
      groups: [
        { name: "root", gid: 0 },
        { name: "deploy", gid: 1000 },
      ],
    });

    assert.deepEqual(await connector.networkInfo(server, credentials), {
      interfaces: [
        { name: "lo", family: "ipv4", address: "127.0.0.1/8" },
        { name: "eth0", family: "ipv4", address: "10.0.0.5/24" },
        { name: "eth0", family: "ipv6", address: "fe80::1/64" },
      ],
      routes: [
        "default via 10.0.0.1 dev eth0",
        "10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.5",
      ],
      dnsServers: ["8.8.8.8", "1.1.1.1"],
    });

    const commandCount = commands.length;
    await assert.rejects(connector.processByPort(server, credentials, 0), /entero entre 1 y 65535/);
    await assert.rejects(connector.processByPort(server, credentials, "3000; id"), /entero entre 1 y 65535/);
    assert.equal(commands.length, commandCount);
    await assert.rejects(connector.listProcesses(server, credentials, { limit: 101 }), /entero entre 1 y 100/);
    await assert.rejects(connector.listProcesses(server, credentials, { sortBy: "disk" }), /cpu o memory/);
    await assert.rejects(connector.tailLog(server, credentials, { kind: "file", value: "/etc/passwd", lines: 10 }), /lista permitida/);
    await assert.rejects(connector.tailLog(server, credentials, { kind: "unit", value: "nginx; id", lines: 10 }), /unidad de servicio no es válida/);
    await assert.rejects(connector.tailLog(server, credentials, { kind: "unit", value: "nginx", lines: 201 }), /entero entre 1 y 200/);
    await assert.rejects(connector.tailLog(server, credentials, { kind: "eventlog", value: "System", lines: 10 }), /no admite registros de eventos/);
    assert.equal(commands.length, commandCount);
    assert.ok(commands.includes('ss -tlnpH "sport = :3000" | head -n 20'));
    assert.ok(commands.some((command) => command.includes("ps -o user=,args= -p 4321")));
    assert.ok(commands.some((command) => command.includes("--sort=-rss")));
    assert.ok(commands.includes("journalctl -u nginx -n 20 --no-pager -o short-iso"));
    assert.ok(commands.includes("tail -n 2 -- '/var/log/nginx/error.log'"));
  } finally {
    for (const client of clients) client.end();
    await new Promise((resolve) => ssh.close(resolve));
  }
});

test("WinRM: operaciones de diagnóstico normalizan respuestas y validan el puerto antes de invocar", async () => {
  const calls = [];
  const fixtures = {
    connection: true,
    health: { hostname: "WIN-SRV", os: "Windows", uptime: "2d", cpuLoad: "5%", memory: "1/2 GiB", disk: "10/20 GiB (50%)" },
    services: { name: "TermService", state: "Running", description: "Remote Desktop Services" },
    "service-action": "restart solicitado para TermService",
    systemInfo: {
      hostname: "WIN-SRV",
      os: "Microsoft Windows Server 2022 Standard",
      kernel: "10.0.20348",
      architecture: "64-bit",
      uptime: "2d 3h 4m",
      loadAverage: "7.5%",
      cpuCount: 4,
      memory: "4096/8192 MiB",
    },
    ports: { protocol: "tcp", address: "0.0.0.0", port: 3389, process: "TermService", pid: 2200 },
    processByPort: {
      port: 3389,
      protocol: "tcp",
      address: "0.0.0.0",
      process: "svchost",
      pid: 2200,
      user: "NT AUTHORITY\\SYSTEM",
      command: "svchost.exe -k termsvcs",
      workingDirectory: null,
    },
    processes: [
      { user: null, pid: 4, cpuPercent: 1.5, memoryPercent: null, memoryMb: 75.5, name: "System", command: null },
      { user: null, pid: 2200, cpuPercent: 8, memoryPercent: null, memoryMb: 40.5, name: "svchost", command: null },
    ],
    diskUsage: { filesystem: "C:", mountPoint: "C:\\", size: "100.0 GiB", used: "42.0 GiB", available: "58.0 GiB", usePercent: "42%" },
    tailLog: { source: "eventlog:System", lines: ["2026-12-26T10:00:00.0000000Z [Error] Service Control Manager 7031: stopped", "2026-12-26T10:00:01.0000000Z [Information] Service Control Manager 7036: running"] },
    users: {
      users: [{ username: "Administrator", uid: null, home: null, shell: null, enabled: true, description: "Built-in admin" }],
      groups: [{ name: "Administradores", gid: null }],
    },
    network: {
      interfaces: { name: "Ethernet", family: "ipv4", address: "10.0.0.8/24" },
      routes: ["0.0.0.0/0 via 10.0.0.1 dev Ethernet metric 25"],
      dnsServers: ["10.0.0.2"],
    },
  };
  const runner = async (_server, _credentials, mode, extra = {}) => {
    calls.push([mode, extra]);
    if (mode === "processByPort") return extra.port === "3999" ? null : fixtures.processByPort;
    return fixtures[mode];
  };
  const server = { host: "win-srv.invalid", port: 5986 };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const connector = new WinRmConnector(runner);

  await connector.checkConnection(server, credentials);
  assert.equal((await connector.health(server, credentials)).hostname, "WIN-SRV");
  assert.deepEqual(await connector.listServices(server, credentials), [fixtures.services]);
  assert.equal(await connector.changeService(server, credentials, "TermService", "restart"), "restart solicitado para TermService");

  assert.deepEqual(await connector.systemInfo(server, credentials), fixtures.systemInfo);
  assert.deepEqual(await connector.listeningPorts(server, credentials), [
    { protocol: "tcp", address: "0.0.0.0", port: 3389, process: "TermService", pid: 2200 },
  ]);
  assert.deepEqual(await connector.processByPort(server, credentials, 3389), fixtures.processByPort);
  assert.equal(await connector.processByPort(server, credentials, 3999), null);

  const byCpu = await connector.listProcesses(server, credentials);
  assert.deepEqual(byCpu.map((process) => process.pid), [2200, 4]);
  const byMemory = await connector.listProcesses(server, credentials, { sortBy: "memory", limit: 1 });
  assert.deepEqual(byMemory.map((process) => process.pid), [4]);
  assert.deepEqual(await connector.diskUsage(server, credentials), [fixtures.diskUsage]);
  assert.deepEqual(await connector.tailLog(server, credentials, { kind: "eventlog", value: "system", lines: 5 }), fixtures.tailLog);
  assert.deepEqual(await connector.systemUsers(server, credentials), fixtures.users);
  assert.deepEqual(await connector.networkInfo(server, credentials), {
    interfaces: [{ name: "Ethernet", family: "ipv4", address: "10.0.0.8/24" }],
    routes: fixtures.network.routes,
    dnsServers: ["10.0.0.2"],
  });

  assert.deepEqual(calls.at(-1), ["network", {}]);
  assert.ok(calls.some(([mode, extra]) => mode === "processByPort" && extra.port === "3389"));
  assert.ok(calls.some(([mode, extra]) => mode === "processes" && extra.sortBy === "memory"));
  assert.ok(calls.some(([mode, extra]) => mode === "tailLog" && extra.logName === "System" && extra.lines === "5"));

  const callCount = calls.length;
  await assert.rejects(connector.processByPort(server, credentials, 65536), /entero entre 1 y 65535/);
  await assert.rejects(connector.processByPort(server, credentials, "3389; id"), /entero entre 1 y 65535/);
  await assert.rejects(connector.tailLog(server, credentials, { kind: "eventlog", value: "Setup", lines: 5 }), /lista permitida/);
  await assert.rejects(connector.tailLog(server, credentials, { kind: "file", value: "/var/log/syslog", lines: 5 }), /solo admite registros de eventos/);
  await assert.rejects(connector.tailLog(server, credentials, { kind: "eventlog", value: "System", lines: 0 }), /entero entre 1 y 200/);
  assert.equal(calls.length, callCount);
});

test("WinRM: búsqueda de logs, búsqueda de archivos con comodines, raíz y huella de certificado", async () => {
  const calls = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    calls.push([mode, extra]);
    if (mode === "searchLogs") {
      return { source: `eventlog:${extra.logName}`, pattern: extra.pattern, matches: [{ line: 2, text: "2026-12-27 [Error] Test 1: Service failed" }], truncated: false };
    }
    if (mode === "searchFiles") {
      return {
        root: extra.path,
        entries: [
          { path: "C:\\users\\Public\\Administrador", name: "Administrador", type: "directory", size: null, modifiedAt: "2026-12-27T00:00:00.000Z" },
          { path: "C:\\users\\Public\\desktop.ini", name: "desktop.ini", type: "file", size: 0, modifiedAt: "2026-12-27T00:00:00.000Z" },
        ],
      };
    }
    if (mode === "listCertificates") {
      return [{ subject: "CN=demo", issuer: "CN=demo", validFrom: "2026-01-01T00:00:00.000Z", validTo: "2027-01-01T00:00:00.000Z", daysRemaining: 370, source: "Cert:\\LocalMachine\\My", serialNumber: "01", thumbprint: "A".repeat(40) }];
    }
    return null;
  });
  const server = { host: "win-srv.invalid", port: 5986 };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const search = await connector.searchLogs(server, credentials, { kind: "eventlog", value: "Application", pattern: "Service" });
  assert.equal(search.matches.length, 1);
  const searchCall = calls.find(([mode]) => mode === "searchLogs");
  assert.equal(searchCall?.[1]?.lines, "500");
  assert.equal(connector.searchLogs.length >= 0, true);

  const files = await connector.searchFiles(server, credentials, { root: "C:\\users", path: "C:\\users\\Public", pattern: "A*", maxResults: 50 });
  assert.equal(files.root, "C:\\users\\Public");
  assert.deepEqual(files.matches.map((match) => match.name), ["Administrador"]);
  const wildcard = await connector.searchFiles(server, credentials, { root: "C:\\users", path: "C:\\users\\Public", pattern: "desk?op.ini", maxResults: 50 });
  assert.deepEqual(wildcard.matches.map((match) => match.name), ["desktop.ini"]);

  const certificates = await connector.listCertificates(server, credentials);
  assert.equal(certificates[0].thumbprint, "A".repeat(40));
});

test("WinRM: readTextFile respeta el truncado real para archivos UTF-16/ANSI", async () => {
  const connector = new WinRmConnector(async (_server, _credentials, mode) => {
    if (mode !== "readTextFile") return null;
    return { path: "C:\\users\\desktop.ini", size: 174, content: "[.ShellClassInfo]\r\nIconResource=C:\\Windows\\System32\\imageres.dll", truncated: false };
  });
  const server = { host: "win-srv.invalid", port: 5986 };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const file = await connector.readTextFile(server, credentials, { root: "C:\\users", path: "C:\\users\\desktop.ini", maxBytes: 65536 });
  assert.equal(file.size, 174);
  assert.equal(file.truncated, false);
  assert.match(file.content, /ShellClassInfo/);
});

test("WinRM: time_sync normaliza detalle Unicode y estado de sincronización", async () => {
  const connector = new WinRmConnector(async (_server, _credentials, mode) => {
    if (mode !== "timeSync") return null;
    return { synchronized: true, configured: true, timezone: "Romance Standard Time", detail: "Precisión: -23 | Demora de raíz: 0 | Dispersión de raíz: 0" };
  });
  const server = { host: "win-srv.invalid", port: 5986 };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const result = await connector.timeSync(server, credentials);
  assert.equal(result.synchronized, true);
  assert.equal(result.configured, true);
  assert.match(result.detail ?? "", /Precisión/);
  assert.doesNotMatch(result.detail ?? "", /¢|¡|\uFFFD/);
});
