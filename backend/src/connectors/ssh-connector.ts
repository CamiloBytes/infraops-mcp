import { createHash, randomUUID } from "node:crypto";
import { Client, type ConnectConfig, type FileEntryWithStats, type SFTPWrapper, type Stats } from "ssh2";
import { StringDecoder } from "node:string_decoder";
import type { HealthSnapshot, ServerCredentials, ServerRecord, ServiceAction, ServiceInfo } from "../types/domain.js";
import type { AdminCommandId, DiskUsageEntry, ListeningPort, NetworkInfo, PortProcessInfo, ProcessInfo, ProcessQuery, RemoteFileSummary, ServerAdminConnector, ServerConnector, ServerDiagnosticsConnector, ServerTerminalConnector, SystemAccounts, SystemInfo, TerminalHandle } from "../interfaces/server-connector.js";
import {
  applyProcessQuery,
  normalizeProcessQuery,
  parseDiskUsage,
  parseListeningPorts,
  parseNetworkInfo,
  parseProcessDetail,
  parseProcessList,
  parseSystemAccounts,
  parseSystemInfo,
  validatePort,
} from "./diagnostic-parsers.js";

const FILE_ROOT = "/var/www/infraops-demo";
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_LISTED_FILES = 100;
const safeFileName = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const diagnosticCommands = {
  systemInfo: [
    "printf '%s\\n' '--INFRAOPS-HOST--'",
    "hostname",
    "printf '%s\\n' '--INFRAOPS-OS--'",
    ". /etc/os-release 2>/dev/null; printf '%s\\n' \"${PRETTY_NAME:-Linux}\"",
    "printf '%s\\n' '--INFRAOPS-KERNEL--'",
    "uname -sr",
    "printf '%s\\n' '--INFRAOPS-ARCH--'",
    "uname -m",
    "printf '%s\\n' '--INFRAOPS-UPTIME--'",
    "uptime -p 2>/dev/null || uptime",
    "printf '%s\\n' '--INFRAOPS-LOAD--'",
    "awk '{print $1 \", \" $2 \", \" $3}' /proc/loadavg",
    "printf '%s\\n' '--INFRAOPS-CPUS--'",
    "nproc 2>/dev/null || getconf _NPROCESSORS_ONLN",
    "printf '%s\\n' '--INFRAOPS-MEMORY--'",
    "free -m 2>/dev/null | awk 'NR==2 {printf \"%s/%s MiB\", $3, $2}'",
  ].join("; "),
  listeningPorts: "ss -tlnpH | head -n 200",
  diskUsage: "df -hP -x tmpfs -x devtmpfs -x squashfs | head -n 200",
  systemUsers: "printf '%s\\n' '--INFRAOPS-USERS--'; getent passwd | cut -d: -f1,3,6,7 | head -n 200; printf '%s\\n' '--INFRAOPS-GROUPS--'; getent group | cut -d: -f1,3 | head -n 200",
  networkInfo: "printf '%s\\n' '--INFRAOPS-INTERFACES--'; ip -o addr show; printf '%s\\n' '--INFRAOPS-ROUTES--'; ip route show 2>/dev/null | head -n 100; printf '%s\\n' '--INFRAOPS-DNS--'; cat /etc/resolv.conf 2>/dev/null",
} as const;
const adminCommands: Record<AdminCommandId, string> = {
  hostname: "hostname",
  uptime: "uptime",
  disk_usage: "df -hP",
  memory_usage: "free -m",
  nginx_status: "systemctl status nginx --no-pager",
  nginx_test: "nginx -t",
  nginx_start: "sudo -n systemctl start nginx",
  nginx_reload: "sudo -n systemctl reload nginx",
  nginx_restart: "sudo -n systemctl restart nginx",
};

function connectConfig(
  server: ServerRecord,
  credentials: ServerCredentials,
  markKeyboardInteractiveRequired: () => void,
): ConnectConfig {
  if (!credentials.hostFingerprint?.startsWith("SHA256:")) {
    throw new Error("Falta la huella SHA-256 del servidor SSH");
  }
  const availableMethods: Array<"publickey" | "password"> = [];
  if (credentials.privateKey) availableMethods.push("publickey");
  if (credentials.password) availableMethods.push("password");
  const attemptedMethods = new Set<string>();
  const config: ConnectConfig = {
    host: server.host,
    port: server.port,
    username: credentials.username,
    readyTimeout: 12_000,
    tryKeyboard: false,
    authHandler: (methodsLeft, _partialSuccess, next) => {
      const offeredMethods = methodsLeft ?? availableMethods;
      const nextMethod = availableMethods.find((method) => offeredMethods.includes(method) && !attemptedMethods.has(method));
      if (nextMethod) {
        attemptedMethods.add(nextMethod);
        next(nextMethod);
        return;
      }
      if (methodsLeft?.includes("keyboard-interactive")) markKeyboardInteractiveRequired();
      (next as unknown as (auth: false) => void)(false);
    },
    hostVerifier: (key: Buffer) => {
      const fingerprint = `SHA256:${createHash("sha256").update(key).digest("base64").replace(/=+$/, "")}`;
      return fingerprint === credentials.hostFingerprint;
    },
  };
  if (credentials.privateKey) config.privateKey = credentials.privateKey;
  if (credentials.passphrase) config.passphrase = credentials.passphrase;
  if (credentials.password) config.password = credentials.password;
  return config;
}

function sshError(error: Error, keyboardInteractiveRequired: boolean): Error {
  return keyboardInteractiveRequired
    ? new Error("El servidor requiere keyboard-interactive/2FA, que no está soportado; no se enviaron desafíos")
    : error;
}

function runSsh(server: ServerRecord, credentials: ServerCredentials, command: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const client = new Client();
    let keyboardInteractiveRequired = false;
    const timer = setTimeout(() => {
      client.end();
      reject(new Error("La conexión SSH excedió el tiempo límite"));
    }, 15_000);
    client.on("ready", () => {
      client.exec(command, { pty: false }, (error, stream) => {
        if (error) {
          clearTimeout(timer); client.end(); reject(error); return;
        }
        let stdout = "";
        let stderr = "";
        let outputBytes = 0;
        function acceptOutput(chunk: Buffer): boolean {
          outputBytes += chunk.length;
          if (outputBytes <= 64 * 1024) return true;
          clearTimeout(timer);
          client.end();
          reject(new Error("La respuesta SSH superó el tamaño permitido"));
          return false;
        }
        stream.on("data", (chunk: Buffer) => {
          if (acceptOutput(chunk)) stdout += chunk.toString("utf8");
        });
        stream.stderr.on("data", (chunk: Buffer) => {
          if (acceptOutput(chunk)) stderr += chunk.toString("utf8");
        });
        stream.on("close", (code: number | null) => {
          clearTimeout(timer); client.end();
          if (code !== 0) reject(new Error(stderr.slice(0, 400) || `El comando remoto terminó con código ${code}`));
          else resolve(stdout.trim());
        });
      });
    }).on("error", (error) => {
      clearTimeout(timer); reject(sshError(error, keyboardInteractiveRequired));
    });
    try {
      client.connect(connectConfig(server, credentials, () => { keyboardInteractiveRequired = true; }));
    } catch (error) {
      clearTimeout(timer);
      reject(error);
    }
  });
}

function callbackValue<T>(start: (callback: (error: Error | undefined, value: T) => void) => void): Promise<T> {
  return new Promise((resolve, reject) => start((error, value) => error ? reject(error) : resolve(value)));
}

function callbackDone(start: (callback: (error: Error | null | undefined) => void) => void): Promise<void> {
  return new Promise((resolve, reject) => start((error) => error ? reject(error) : resolve()));
}

function sftpStat(sftp: SFTPWrapper, path: string): Promise<Stats> {
  return callbackValue((callback) => sftp.lstat(path, callback));
}

function sftpRealpath(sftp: SFTPWrapper, path: string): Promise<string> {
  return callbackValue((callback) => sftp.realpath(path, callback));
}

function isMissingFile(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  const code = (error as NodeJS.ErrnoException).code;
  return code === "ENOENT" || code === "2" || error.message.toLowerCase().includes("no such file");
}

function validateFileName(fileName: string): void {
  if (!safeFileName.test(fileName) || fileName === "." || fileName === "..") {
    throw new Error("El nombre del archivo no está permitido");
  }
}

async function verifyFileRoot(sftp: SFTPWrapper): Promise<void> {
  const stats = await sftpStat(sftp, FILE_ROOT);
  if (!stats.isDirectory() || stats.isSymbolicLink() || await sftpRealpath(sftp, FILE_ROOT) !== FILE_ROOT) {
    throw new Error("La raíz remota permitida no es un directorio seguro");
  }
}

function verifyRegularFile(stats: Stats): void {
  if (!stats.isFile() || stats.isSymbolicLink()) throw new Error("El destino no es un archivo regular");
}

async function readFileStats(sftp: SFTPWrapper, fileName: string): Promise<Stats> {
  validateFileName(fileName);
  await verifyFileRoot(sftp);
  const fullPath = `${FILE_ROOT}/${fileName}`;
  const stats = await sftpStat(sftp, fullPath);
  verifyRegularFile(stats);
  if (stats.size < 0 || stats.size > MAX_FILE_BYTES) throw new Error("El archivo supera el tamaño permitido");
  if (await sftpRealpath(sftp, fullPath) !== fullPath) throw new Error("La ruta remota sale de la raíz permitida");
  return stats;
}

function runSftp<T>(
  server: ServerRecord,
  credentials: ServerCredentials,
  operation: (sftp: SFTPWrapper) => Promise<T>,
): Promise<T> {
  return new Promise((resolve, reject) => {
    const client = new Client();
    let keyboardInteractiveRequired = false;
    let settled = false;
    const timer = setTimeout(() => finish(new Error("La transferencia SSH excedió el tiempo límite")), 15_000);
    function finish(error: Error | null, value?: T) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      client.end();
      if (error) reject(error);
      else resolve(value as T);
    }
    client.on("ready", () => {
      client.sftp((error, sftp) => {
        if (error) { finish(error); return; }
        sftp.on("error", (sftpError: Error) => finish(sftpError));
        operation(sftp).then(
          (value) => finish(null, value),
          (operationError: Error) => finish(operationError),
        );
      });
    }).on("error", (error) => finish(sshError(error, keyboardInteractiveRequired)));
    try {
      client.connect(connectConfig(server, credentials, () => { keyboardInteractiveRequired = true; }));
    } catch (error) {
      finish(error instanceof Error ? error : new Error("No se pudo iniciar SSH"));
    }
  });
}

export class SshConnector implements ServerConnector, ServerAdminConnector, ServerTerminalConnector, ServerDiagnosticsConnector {
  openTerminal(server: ServerRecord, credentials: ServerCredentials, onData: (data: string) => void, onClose: () => void): Promise<TerminalHandle> {
    return new Promise((resolve, reject) => {
      const client = new Client();
      const decoder = new StringDecoder("utf8");
      let keyboardInteractiveRequired = false;
      let settled = false;
      let closed = false;
      const finish = (error?: Error) => {
        if (closed) return;
        closed = true;
        clearTimeout(timer);
        client.end();
        if (!settled) reject(error ?? new Error("La sesión SSH se cerró antes de iniciar"));
        else onClose();
      };
      const timer = setTimeout(() => finish(new Error("La conexión SSH excedió el tiempo límite")), 15_000);
      client.on("ready", () => {
        client.shell({ term: "xterm-256color", rows: 24, cols: 80 }, (error, stream) => {
          if (error) { finish(error); return; }
          if (closed) { stream.close(); return; }
          clearTimeout(timer);
          stream.on("data", (chunk: Buffer) => onData(decoder.write(chunk)));
          stream.stderr.on("data", (chunk: Buffer) => onData(decoder.write(chunk)));
          stream.on("close", () => finish());
          settled = true;
          resolve({
            write: (data) => { if (!closed) stream.write(data); },
            resize: (cols, rows) => { if (!closed) stream.setWindow(rows, cols, 0, 0); },
            close: () => finish(),
          });
        });
      }).on("error", (error) => finish(sshError(error, keyboardInteractiveRequired)))
        .on("close", () => finish());
      try {
        client.connect(connectConfig(server, credentials, () => { keyboardInteractiveRequired = true; }));
      } catch (error) {
        finish(error instanceof Error ? error : new Error("No se pudo iniciar SSH"));
      }
    });
  }

  async checkConnection(server: ServerRecord, credentials: ServerCredentials): Promise<void> {
    await runSsh(server, credentials, "hostname");
  }

  async health(server: ServerRecord, credentials: ServerCredentials): Promise<HealthSnapshot> {
    const raw = await runSsh(server, credentials,
      "hostname; . /etc/os-release 2>/dev/null; printf '%s\\n' \"${PRETTY_NAME:-Linux}\"; uptime -p 2>/dev/null || uptime; awk '{print $1}' /proc/loadavg; free -m 2>/dev/null | awk 'NR==2 {printf \"%s/%s MiB\\n\", $3, $2}'; df -hP / | awk 'NR==2 {printf \"%s de %s (%s)\\n\", $3, $2, $5}'",
    );
    const parts = raw.split("\n");
    return {
      hostname: parts[0] || server.host,
      os: parts[1] || "Linux",
      uptime: parts[2] || "No disponible",
      cpuLoad: parts[3] || "No disponible",
      memory: parts[4] || "No disponible",
      disk: parts[5] || "No disponible",
    };
  }

  async listServices(server: ServerRecord, credentials: ServerCredentials): Promise<ServiceInfo[]> {
    const raw = await runSsh(server, credentials, "systemctl list-units --type=service --all --no-legend --no-pager | head -n 100");
    return raw.split("\n").filter(Boolean).map((line) => {
      const columns = line.trim().split(/\s+/);
      return { name: columns[0] ?? "", state: `${columns[2] ?? "unknown"}/${columns[3] ?? "unknown"}`, description: columns.slice(4).join(" ") };
    }).filter((service) => service.name.endsWith(".service"));
  }

  async changeService(server: ServerRecord, credentials: ServerCredentials, serviceName: string, action: ServiceAction): Promise<string> {
    if (!/^[a-zA-Z0-9_.@:-]{1,128}$/.test(serviceName)) throw new Error("Nombre de servicio no válido");
    await runSsh(server, credentials, `sudo -n systemctl ${action} -- ${serviceName}`);
    return `${action} solicitado para ${serviceName}`;
  }

  async systemInfo(server: ServerRecord, credentials: ServerCredentials): Promise<SystemInfo> {
    return parseSystemInfo(await runSsh(server, credentials, diagnosticCommands.systemInfo));
  }

  async listeningPorts(server: ServerRecord, credentials: ServerCredentials): Promise<ListeningPort[]> {
    return parseListeningPorts(await runSsh(server, credentials, diagnosticCommands.listeningPorts));
  }

  async processByPort(server: ServerRecord, credentials: ServerCredentials, port: number): Promise<PortProcessInfo | null> {
    const validPort = validatePort(port);
    const ports = parseListeningPorts(await runSsh(server, credentials, `ss -tlnpH "sport = :${validPort}" | head -n 20`));
    const entry = ports.find((item) => item.port === validPort);
    if (!entry) return null;
    if (entry.pid === null) {
      return {
        port: validPort,
        protocol: "tcp",
        address: entry.address,
        process: entry.process,
        pid: null,
        user: null,
        command: null,
        workingDirectory: null,
      };
    }
    const detail = parseProcessDetail(await runSsh(
      server,
      credentials,
      `ps -o user=,args= -p ${entry.pid}; printf '\\n--INFRAOPS-CWD--\\n'; readlink /proc/${entry.pid}/cwd 2>/dev/null || true`,
    ));
    return {
      port: validPort,
      protocol: "tcp",
      address: entry.address,
      process: entry.process,
      pid: entry.pid,
      ...detail,
    };
  }

  async listProcesses(server: ServerRecord, credentials: ServerCredentials, options: ProcessQuery = {}): Promise<ProcessInfo[]> {
    const query = normalizeProcessQuery(options);
    const sortFlag = query.sortBy === "memory" ? "-rss" : "-pcpu";
    const raw = await runSsh(
      server,
      credentials,
      `ps -eo user=,pid=,pcpu=,pmem=,rss=,comm=,args= --sort=${sortFlag} | head -n 200`,
    );
    return applyProcessQuery(parseProcessList(raw), query);
  }

  async diskUsage(server: ServerRecord, credentials: ServerCredentials): Promise<DiskUsageEntry[]> {
    return parseDiskUsage(await runSsh(server, credentials, diagnosticCommands.diskUsage));
  }

  async systemUsers(server: ServerRecord, credentials: ServerCredentials): Promise<SystemAccounts> {
    return parseSystemAccounts(await runSsh(server, credentials, diagnosticCommands.systemUsers));
  }

  async networkInfo(server: ServerRecord, credentials: ServerCredentials): Promise<NetworkInfo> {
    return parseNetworkInfo(await runSsh(server, credentials, diagnosticCommands.networkInfo));
  }

  runAdminCommand(server: ServerRecord, credentials: ServerCredentials, command: AdminCommandId): Promise<string> {
    if (!Object.hasOwn(adminCommands, command)) return Promise.reject(new Error("La operación administrativa no está permitida"));
    return runSsh(server, credentials, adminCommands[command]);
  }

  listFiles(server: ServerRecord, credentials: ServerCredentials): Promise<RemoteFileSummary[]> {
    return runSftp(server, credentials, async (sftp) => {
      await verifyFileRoot(sftp);
      const entries = await callbackValue<FileEntryWithStats[]>((callback) => sftp.readdir(FILE_ROOT, callback));
      return entries
        .filter((entry) => safeFileName.test(entry.filename) && !entry.filename.startsWith(".")
          && entry.attrs.isFile() && !entry.attrs.isSymbolicLink())
        .slice(0, MAX_LISTED_FILES)
        .map((entry) => ({
          fileName: entry.filename,
          size: entry.attrs.size,
          modifiedAt: new Date(entry.attrs.mtime * 1000).toISOString(),
        }));
    });
  }

  downloadFile(server: ServerRecord, credentials: ServerCredentials, fileName: string): Promise<Buffer> {
    return runSftp(server, credentials, async (sftp) => {
      await readFileStats(sftp, fileName);
      const content = await callbackValue<Buffer>((callback) => sftp.readFile(`${FILE_ROOT}/${fileName}`, callback));
      if (content.byteLength > MAX_FILE_BYTES) throw new Error("El archivo supera el tamaño permitido");
      return content;
    });
  }

  writeIndexFile(server: ServerRecord, credentials: ServerCredentials, content: Buffer): Promise<void> {
    if (content.byteLength > MAX_FILE_BYTES) return Promise.reject(new Error("El archivo supera el tamaño permitido"));
    return runSftp(server, credentials, async (sftp) => {
      await verifyFileRoot(sftp);
      const destination = `${FILE_ROOT}/index.html`;
      try {
        const existing = await sftpStat(sftp, destination);
        verifyRegularFile(existing);
      } catch (error) {
        if (!isMissingFile(error)) throw error;
      }

      const temporaryPath = `${FILE_ROOT}/.infraops-${randomUUID()}.tmp`;
      try {
        await callbackDone((callback) => sftp.writeFile(temporaryPath, content, { flag: "wx", mode: 0o644 }, callback));
        await verifyFileRoot(sftp);
        const temporaryStats = await sftpStat(sftp, temporaryPath);
        verifyRegularFile(temporaryStats);
        if (await sftpRealpath(sftp, temporaryPath) !== temporaryPath) throw new Error("El archivo temporal sale de la raíz permitida");
        try {
          const current = await sftpStat(sftp, destination);
          verifyRegularFile(current);
        } catch (error) {
          if (!isMissingFile(error)) throw error;
        }
        await callbackDone((callback) => sftp.ext_openssh_rename(temporaryPath, destination, callback));
      } catch (error) {
        await callbackDone((callback) => sftp.unlink(temporaryPath, callback)).catch(() => undefined);
        throw error;
      }
    });
  }
}
