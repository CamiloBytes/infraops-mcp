import { createHash, randomUUID, X509Certificate } from "node:crypto";
import { Client, type ConnectConfig, type FileEntryWithStats, type SFTPWrapper, type Stats } from "ssh2";
import { StringDecoder } from "node:string_decoder";
import type { HealthSnapshot, ServerCredentials, ServerRecord, ServiceAction, ServiceInfo } from "../types/domain.js";
import { allowedLogFiles } from "../interfaces/server-connector.js";
import type {
  AdminCommandId,
  CertificateInfo,
  ConnectorCapability,
  CreateFolderRequest,
  CreateSharedFolderRequest,
  DiskUsageEntry,
  FileOperationResult,
  FilePermissionInfo,
  FirewallRuleInfo,
  FolderUsage,
  LinuxAccessConnector,
  LinuxAuthorizedKeyState,
  LinuxFirewallBackend,
  LinuxFirewallConnector,
  LinuxFirewallPortRule,
  LinuxFirewallPortState,
  LinuxGroupState,
  LinuxPackageCacheState,
  LinuxPackageConnector,
  LinuxPackageManager,
  LinuxPackageState,
  LinuxApparmorMode,
  LinuxApparmorProfileState,
  LinuxFileAclEntry,
  LinuxFileAclState,
  LinuxFilesConnector,
  LinuxFstabState,
  LinuxAppServiceName,
  LinuxAppServiceState,
  LinuxAppsConnector,
  LinuxAppsInventory,
  LinuxBackupConnector,
  LinuxBackupInventory,
  LinuxBootstrapState,
  LinuxRepositoriesInventory,
  LinuxRepositoryState,
  LinuxBackupState,
  LinuxHardeningInventory,
  LinuxCronConnector,
  LinuxCronJobState,
  LinuxJournaldRetentionState,
  LinuxLogInventory,
  LinuxLogsConnector,
  LinuxTlsCertificateState,
  LinuxTlsConnector,
  LinuxTlsInventory,
  LinuxKernelConnector,
  LinuxKernelModuleState,
  LinuxFsState,
  LinuxLvmLvState,
  LinuxMkfsState,
  LinuxNetworkConnector,
  LinuxNetworkDnsState,
  LinuxNetworkInventory,
  LinuxNetworkRouteState,
  LinuxNetworkTopologyState,
  LinuxNetplanState,
  LinuxNfsExportState,
  LinuxPowerAction,
  LinuxPowerConnector,
  LinuxPowerState,
  LinuxQuotaInventory,
  LinuxQuotaState,
  LinuxSambaShareState,
  LinuxSecurityConnector,
  LinuxSharesInventory,
  LinuxSecurityInventory,
  LinuxSecurityUpdatesState,
  LinuxSelinuxBooleanState,
  LinuxSelinuxMode,
  LinuxSelinuxModeState,
  LinuxSshConfigInventory,
  LinuxSshDirectiveState,
  LinuxStorageConnector,
  LinuxStorageInventory,
  LinuxSudoersTemplateState,
  LinuxSystemInventory,
  LinuxUserState,
  LinuxWebConnector,
  LinuxWebSiteCreateInput,
  LinuxWebInventory,
  LinuxWebServiceName,
  LinuxWebServiceState,
  LinuxWebSiteServer,
  LinuxWebSiteState,
  ListeningPort,
  LinuxSysctlConnector,
  LinuxSystemdConnector,
  LogSearchQuery,
  LogSearchResult,
  LogSources,
  LogTail,
  LogTailQuery,
  NetworkConnectionInfo,
  NetworkInfo,
  NetworkProbeResult,
  PackageInfo,
  PackageUpdate,
  PortProcessInfo,
  ProcessInfo,
  ProcessQuery,
  RebootStatus,
  RemoteDirectoryEntry,
  RemoteDirectoryListing,
  RemoteFileSearchRequest,
  RemoteFileSearchResult,
  RemoteFileSummary,
  RemotePathRequest,
  RemoteTextFile,
  ScheduledTaskInfo,
  ServerAdminConnector,
  ServerConnector,
  ServerDiagnosticsConnector,
  ServerFilesConnector,
  ServerInventoryConnector,
  SysctlValueState,
  SystemdUnitAction,
  SystemdUnitActiveState,
  SystemdUnitEnabledState,
  SystemdUnitMaskedState,
  ServerTerminalConnector,
  SetPermissionsRequest,
  SharedFolderInfo,
  SystemAccounts,
  SystemInfo,
  TerminalHandle,
  TimeSyncStatus,
} from "../interfaces/server-connector.js";
import { validateNetworkProbe } from "../network-probe.js";
import { parseLinuxSystemInventory, LINUX_SYSTEM_INVENTORY_COMMAND } from "./linux-inventory.js";
import { isAllowedLinuxSelinuxBoolean, parseLinuxSecurityInventory, LINUX_SECURITY_INVENTORY_COMMAND } from "./linux-security.js";
import {
  LINUX_FS_HELPER,
  LINUX_QUOTA_INVENTORY_COMMAND,
  LINUX_SHARES_INVENTORY_COMMAND,
  parseLinuxFileAclState,
  parseLinuxNfsExportState,
  parseLinuxQuotaInventory,
  parseLinuxQuotaState,
  parseLinuxSambaShareState,
  parseLinuxSharesInventory,
} from "./linux-fs.js";
import {
  LINUX_STORAGE_HELPER,
  LINUX_STORAGE_INVENTORY_COMMAND,
  parseLinuxFstabState,
  parseLinuxFsState,
  parseLinuxLvmState,
  parseLinuxMkfsState,
  parseLinuxStorageInventory,
} from "./linux-storage.js";
import {
  LINUX_TLS_LISTENERS_COMMAND,
  parseLinuxTlsListeners,
} from "./linux-tls.js";
import {
  LINUX_APPS_HELPER,
  LINUX_APPS_INVENTORY_COMMAND,
  parseLinuxAppServiceState,
  parseLinuxAppsInventory,
} from "./linux-apps.js";
import {
  LINUX_HARDENING_INVENTORY_COMMAND,
  parseLinuxHardeningInventory,
} from "./linux-hardening.js";
import {
  LINUX_BACKUP_HELPER,
  LINUX_BACKUP_INVENTORY_COMMAND,
  parseLinuxBackupInventory,
  parseLinuxBackupState,
} from "./linux-backup.js";
import {
  LINUX_REPO_HELPER,
  LINUX_REPOSITORIES_INVENTORY_COMMAND,
  parseLinuxRepositoriesInventory,
} from "./linux-repos.js";
import {
  LINUX_LOG_HELPER,
  LINUX_LOG_INVENTORY_COMMAND,
  parseLinuxJournaldRetentionState,
  parseLinuxLogInventory,
} from "./linux-logs.js";
import {
  LINUX_NETWORK_HELPER,
  LINUX_NETWORK_INVENTORY_COMMAND,
  parseLinuxNetworkDnsState,
  parseLinuxNetworkInventory,
  parseLinuxNetworkTopologyState,
  parseLinuxNetworkRouteState,
  parseLinuxNetplanState,
} from "./linux-network.js";
import {
  applyProcessQuery,
  normalizeLogQuery,
  normalizeProcessQuery,
  normalizeSearchQuery,
  parseDiskUsage,
  parseListeningPorts,
  parseLogTail,
  parseNetworkInfo,
  parseProcessDetail,
  parseProcessList,
  parseSystemAccounts,
  parseSystemInfo,
  validatePort,
} from "./diagnostic-parsers.js";
import {
  journalPriority,
  MAX_FILE_SEARCH_RESULTS,
  MAX_FILE_SEARCH_SCANNED,
  MAX_TEXT_BYTES,
  normalizePackages,
  parseConnections,
  parseFirewallRules,
  parseFolderUsage,
  parseLogSearch,
  matchesFilePattern,
  isValidLinuxPackageName,
  parseFirewalldPortRuleState,
  parseLinuxSecurityUpdates,
  parseLogSources,
  parsePackages,
  parsePendingUpdates,
  parsePermissions,
  parseRebootStatus,
  parseScheduledTasks,
  parseShares,
  parseTimeSync,
  parseUfwPortRuleState,
  shellQuote,
  stripRpmArchitecture,
  validateSearchPattern,
} from "./operations-parsers.js";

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
  nginx_start: "sudo -n /usr/local/sbin/infraops-service-helper start nginx.service",
  nginx_reload: "sudo -n /usr/local/sbin/infraops-service-helper reload nginx.service",
  nginx_restart: "sudo -n /usr/local/sbin/infraops-service-helper restart nginx.service",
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

type SshExecuteOptions = { timeoutMs?: number };
type SshExecutor = (server: ServerRecord, credentials: ServerCredentials, command: string, options?: SshExecuteOptions) => Promise<string>;
const SSH_REMOTE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

function runSsh(server: ServerRecord, credentials: ServerCredentials, command: string, options?: SshExecuteOptions): Promise<string> {
  return new Promise((resolve, reject) => {
    const client = new Client();
    let keyboardInteractiveRequired = false;
    const timer = setTimeout(() => {
      client.end();
      reject(new Error("La conexión SSH excedió el tiempo límite"));
    }, options?.timeoutMs ?? 15_000);
    client.on("ready", () => {
      const remoteCommand = `export PATH=${SSH_REMOTE_PATH}\${PATH:+:$PATH}; ${command}`;
      client.exec(remoteCommand, { pty: false }, (error, stream) => {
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

function assertRemotePath(value: string): string {
  if (!value.startsWith("/") || value.length > 4096 || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new Error("La ruta remota no es válida");
  }
  const segments = value.split("/").filter(Boolean);
  if (segments.length === 0 || segments.some((segment) => segment === "." || segment === "..")) {
    throw new Error("La ruta remota no puede salir de la raíz permitida");
  }
  return value.length > 1 ? value.replace(/\/+$/, "") : value;
}

function isWithinRoot(root: string, path: string): boolean {
  return path === root || path.startsWith(`${root === "/" ? "" : root}/`);
}

function remoteJoin(parent: string, name: string): string {
  return parent === "/" ? `/${name}` : `${parent}/${name}`;
}

async function secureSftpEntry(sftp: SFTPWrapper, root: string, path: string): Promise<Stats> {
  const safeRoot = assertRemotePath(root);
  const safePath = assertRemotePath(path);
  if (!isWithinRoot(safeRoot, safePath)) throw new Error("La ruta remota sale de la raíz permitida");
  const realRoot = await sftpRealpath(sftp, safeRoot);
  if (realRoot !== safeRoot) throw new Error("La raíz remota permitida no es un directorio seguro");
  const stats = await sftpStat(sftp, safePath);
  if (stats.isSymbolicLink()) throw new Error("La ruta remota es un enlace simbólico");
  const realPath = await sftpRealpath(sftp, safePath);
  if (realPath !== safePath || !isWithinRoot(safeRoot, realPath)) throw new Error("La ruta remota sale de la raíz permitida");
  return stats;
}

function assertSafePathArgument(value: string): string {
  const safe = assertRemotePath(value);
  if (safe.length > 4000) throw new Error("La ruta remota es demasiado larga");
  return safe;
}

function validateOptionalMode(mode: string | undefined): string | null {
  if (mode === undefined) return null;
  if (!/^[0-7]{3,4}$/.test(mode)) throw new Error("El modo debe ser octal de 3 o 4 dígitos");
  return mode;
}

function validateOptionalOwner(value: string | undefined): string | null {
  if (value === undefined) return null;
  if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(value)) throw new Error("El propietario o grupo no es válido");
  return value;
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

export class SshConnector implements ServerConnector, ServerAdminConnector, ServerTerminalConnector, ServerDiagnosticsConnector, ServerFilesConnector, ServerInventoryConnector, LinuxSysctlConnector, LinuxSystemdConnector, LinuxFirewallConnector, LinuxPackageConnector, LinuxAccessConnector, LinuxWebConnector, LinuxPowerConnector, LinuxSecurityConnector, LinuxFilesConnector, LinuxStorageConnector, LinuxNetworkConnector, LinuxKernelConnector, LinuxCronConnector, LinuxLogsConnector, LinuxBackupConnector, LinuxAppsConnector, LinuxTlsConnector {
  readonly capabilities: readonly ConnectorCapability[] = ["admin", "diagnostics", "files", "inventory", "terminal", "linux.sysctl", "linux.systemd", "linux.firewall", "linux.package", "linux.access", "linux.web", "linux.power", "linux.security", "linux.files", "linux.storage", "linux.network", "linux.kernel", "linux.cron", "linux.logs", "linux.backup", "linux.apps", "linux.tls"];

  constructor(private readonly execute: SshExecutor = runSsh) {}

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
    await this.execute(server, credentials, "hostname");
  }

  async health(server: ServerRecord, credentials: ServerCredentials): Promise<HealthSnapshot> {
    const raw = await this.execute(server, credentials,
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
    const raw = await this.execute(server, credentials, "systemctl list-units --type=service --all --no-legend --no-pager | head -n 100; printf '\\n--INFRAOPS-UNITFILES--\\n'; systemctl list-unit-files --type=service --no-legend --no-pager | head -n 200");
    const [unitsPart = "", filesPart = ""] = raw.split("--INFRAOPS-UNITFILES--");
    const fileStates = new Map<string, string>();
    for (const line of filesPart.split(/\r?\n/)) {
      const columns = line.trim().split(/\s+/);
      if (columns[0] && columns[1]) fileStates.set(columns[0], columns[1]);
    }
    return unitsPart.split("\n").filter(Boolean).map((line) => {
      const columns = line.trim().split(/\s+/);
      const name = columns[0] ?? "";
      const unitFileState = fileStates.get(name);
      return {
        name,
        state: `${columns[2] ?? "unknown"}/${columns[3] ?? "unknown"}`,
        description: columns.slice(4).join(" "),
        enabled: unitFileState ? unitFileState === "enabled" : null,
        startupType: unitFileState ?? null,
        pid: null,
        memoryMb: null,
      };
    }).filter((service) => service.name.endsWith(".service"));
  }

  async changeService(server: ServerRecord, credentials: ServerCredentials, serviceName: string, action: ServiceAction): Promise<string> {
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,127}$/.test(serviceName)) throw new Error("Nombre de servicio no válido");
    if (!["start", "stop", "restart", "reload"].includes(action)) throw new Error("Acción de servicio no válida");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-service-helper ${action} ${shellQuote(serviceName)}`);
    return `${action} solicitado para ${serviceName}`;
  }

  private validateSysctlKey(key: string): void {
    if (!/^[a-z0-9_.-]{1,80}$/.test(key)) throw new Error("Clave sysctl no válida");
  }

  async getSysctlValue(server: ServerRecord, credentials: ServerCredentials, key: string): Promise<SysctlValueState> {
    this.validateSysctlKey(key);
    const raw = await this.execute(server, credentials, `sysctl -n ${shellQuote(key)}`);
    const value = raw.trim().split(/\s+/)[0] ?? "";
    if (!/^\d+$/.test(value)) throw new Error("Valor sysctl remoto no válido");
    return { key, value };
  }

  async setSysctlValue(server: ServerRecord, credentials: ServerCredentials, key: string, value: string): Promise<SysctlValueState> {
    this.validateSysctlKey(key);
    if (!/^\d{1,10}$/.test(value)) throw new Error("Valor sysctl no válido");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-sysctl-helper set ${key} ${value}`);
    return this.getSysctlValue(server, credentials, key);
  }

  private validateSystemdUnit(unitName: string): void {
    if (!/^[A-Za-z0-9_.@:-]{1,120}\.(service|timer|socket)$/.test(unitName)) throw new Error("Unidad systemd no válida");
  }

  async getSystemdUnitEnabledState(server: ServerRecord, credentials: ServerCredentials, unitName: string): Promise<SystemdUnitEnabledState> {
    this.validateSystemdUnit(unitName);
    const raw = await this.execute(server, credentials, `systemctl is-enabled ${shellQuote(unitName)} 2>/dev/null || true`);
    const state = raw.trim().split(/\r?\n/)[0]?.trim() || "unknown";
    return { unitName, state, enabled: state === "enabled" || state === "enabled-runtime" };
  }

  async setSystemdUnitEnabled(server: ServerRecord, credentials: ServerCredentials, unitName: string, enabled: boolean): Promise<SystemdUnitEnabledState> {
    this.validateSystemdUnit(unitName);
    const action = enabled ? "enable" : "disable";
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-service-helper ${action} ${unitName}`);
    return this.getSystemdUnitEnabledState(server, credentials, unitName);
  }

  async getSystemdUnitActiveState(server: ServerRecord, credentials: ServerCredentials, unitName: string): Promise<SystemdUnitActiveState> {
    this.validateSystemdUnit(unitName);
    const raw = await this.execute(server, credentials, `systemctl is-active ${shellQuote(unitName)} 2>/dev/null || true`);
    const state = raw.trim().split(/\r?\n/)[0]?.trim() || "unknown";
    return { unitName, state, active: state === "active" };
  }

  async setSystemdUnitActive(server: ServerRecord, credentials: ServerCredentials, unitName: string, action: SystemdUnitAction): Promise<SystemdUnitActiveState> {
    this.validateSystemdUnit(unitName);
    if (!["start", "stop", "restart", "reload"].includes(action)) throw new Error("Acción systemd no válida");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-service-helper ${action} ${unitName}`);
    return this.getSystemdUnitActiveState(server, credentials, unitName);
  }

  async getSystemdUnitMaskedState(server: ServerRecord, credentials: ServerCredentials, unitName: string): Promise<SystemdUnitMaskedState> {
    this.validateSystemdUnit(unitName);
    const raw = await this.execute(server, credentials, `systemctl is-enabled ${shellQuote(unitName)} 2>/dev/null || true`);
    const state = raw.trim().split(/\r?\n/)[0]?.trim() || "unknown";
    return { unitName, state, masked: state === "masked" || state === "masked-runtime" };
  }

  async setSystemdUnitMasked(server: ServerRecord, credentials: ServerCredentials, unitName: string, masked: boolean): Promise<SystemdUnitMaskedState> {
    this.validateSystemdUnit(unitName);
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-service-helper ${masked ? "mask" : "unmask"} ${unitName}`);
    return this.getSystemdUnitMaskedState(server, credentials, unitName);
  }

  private validateKernelModule(moduleName: string): string {
    const allowlist = ["8021q", "bonding", "br_netfilter", "bridge", "dummy", "loop", "nf_conntrack", "overlay", "vxlan", "wireguard"];
    if (typeof moduleName !== "string" || !allowlist.includes(moduleName)) throw new Error("El módulo de kernel no está en la allowlist");
    return moduleName;
  }

  async getLinuxKernelModuleState(server: ServerRecord, credentials: ServerCredentials, moduleName: string): Promise<LinuxKernelModuleState> {
    const safe = this.validateKernelModule(moduleName);
    const raw = await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-kernel-helper module-state ${safe} 2>/dev/null || true`);
    const [available, loaded] = raw.trim().split(/\r?\n/).pop()?.split("|") ?? ["0", "0"];
    if (available !== "1") return { moduleName: safe, available: false, loaded: false };
    return { moduleName: safe, available: true, loaded: loaded === "1" };
  }

  async setLinuxKernelModuleState(server: ServerRecord, credentials: ServerCredentials, moduleName: string, loaded: boolean): Promise<LinuxKernelModuleState> {
    const safe = this.validateKernelModule(moduleName);
    if (typeof loaded !== "boolean") throw new Error("El estado del módulo de kernel no es válido");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-kernel-helper module-${loaded ? "load" : "unload"} ${safe}`, { timeoutMs: 30_000 });
    return this.getLinuxKernelModuleState(server, credentials, safe);
  }

  private validateCronName(name: string): string {
    if (typeof name !== "string" || !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(name)) throw new Error("El nombre de cron no es válido");
    return name;
  }

  async getLinuxCronJobState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxCronJobState> {
    const safe = this.validateCronName(name);
    const raw = await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-cron-helper state ${safe} 2>/dev/null || true`);
    const [available, present, encoded] = raw.trim().split(/\r?\n/).pop()?.split("|") ?? ["0", "0", ""];
    if (present !== "1") return { name: safe, available: available === "1", present: false, content: null };
    let content = "";
    try { content = Buffer.from(encoded ?? "", "base64").toString("utf8"); } catch { content = ""; }
    return { name: safe, available: available === "1", present: true, content };
  }

  async setLinuxCronJob(server: ServerRecord, credentials: ServerCredentials, name: string, input: { schedule: string; user: string; command: string }): Promise<LinuxCronJobState> {
    const safe = this.validateCronName(name);
    if (typeof input.schedule !== "string" || input.schedule.length > 100 || /[\r\n\u0000]/.test(input.schedule)) throw new Error("La expresión cron no es válida");
    if (typeof input.user !== "string" || !/^[a-z_][a-z0-9_.-]{0,31}$/.test(input.user)) throw new Error("El usuario cron no es válido");
    if (typeof input.command !== "string" || input.command.length > 500 || /[\r\n\u0000]/.test(input.command)) throw new Error("El comando cron no es válido");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-cron-helper set ${safe} ${shellQuote(input.schedule)} ${input.user} ${shellQuote(input.command)}`, { timeoutMs: 30_000 });
    return this.getLinuxCronJobState(server, credentials, safe);
  }

  async restoreLinuxCronJob(server: ServerRecord, credentials: ServerCredentials, name: string, content: string | null): Promise<LinuxCronJobState> {
    const safe = this.validateCronName(name);
    const encoded = content === null ? "-" : (() => {
      if (content.length === 0 || content.length > 2000 || content.includes("\u0000")) throw new Error("El snapshot cron no es válido");
      return Buffer.from(content, "utf8").toString("base64");
    })();
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-cron-helper restore ${safe} ${encoded === "-" ? "-" : shellQuote(encoded)}`, { timeoutMs: 30_000 });
    return this.getLinuxCronJobState(server, credentials, safe);
  }

  async getLinuxLogInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxLogInventory> {
    return parseLinuxLogInventory(await this.execute(server, credentials, LINUX_LOG_INVENTORY_COMMAND));
  }

  async getLinuxJournaldRetentionState(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxJournaldRetentionState> {
    return parseLinuxJournaldRetentionState(await this.execute(server, credentials, `sudo -n ${LINUX_LOG_HELPER} state 2>/dev/null || true`));
  }

  async setLinuxJournaldRetention(server: ServerRecord, credentials: ServerCredentials, content: string | null): Promise<LinuxJournaldRetentionState> {
    if (content === null) {
      await this.execute(server, credentials, `sudo -n ${LINUX_LOG_HELPER} clear`, { timeoutMs: 30_000 });
    } else {
      if (!/^\[Journal\]\nSystemMaxUse=(?:50M|100M|200M|500M|1G|2G|5G)\n$/.test(content)) throw new Error("La configuración de retención journald no es válida");
      const encoded = Buffer.from(content, "utf8").toString("base64");
      await this.execute(server, credentials, `sudo -n ${LINUX_LOG_HELPER} set ${shellQuote(encoded)}`, { timeoutMs: 30_000 });
    }
    return this.getLinuxJournaldRetentionState(server, credentials);
  }

  private validateBackupName(name: string): string {
    if (typeof name !== "string" || !/^[a-z0-9][a-z0-9_-]{0,47}$/.test(name)) throw new Error("El nombre de backup no es válido");
    return name;
  }

  async getLinuxBackupInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxBackupInventory> {
    return parseLinuxBackupInventory(await this.execute(server, credentials, LINUX_BACKUP_INVENTORY_COMMAND));
  }

  async getLinuxRepositoriesInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxRepositoriesInventory> {
    return parseLinuxRepositoriesInventory(await this.execute(server, credentials, LINUX_REPOSITORIES_INVENTORY_COMMAND));
  }

  private validateLinuxBootstrap(profile: string, user: string): { profile: "helpers" | "base"; user: string } {
    if (profile !== "helpers" && profile !== "base") throw new Error("El perfil de bootstrap no es válido");
    if (typeof user !== "string" || !/^[a-z_][a-z0-9_-]{0,31}$/.test(user) || user === "root") {
      throw new Error("El usuario de bootstrap no es válido");
    }
    return { profile, user };
  }

  private parseLinuxBootstrapState(raw: string, profile: "helpers" | "base"): LinuxBootstrapState {
    const line = raw.trim().split(/\r?\n/).pop() ?? "";
    const parts = line.split("|");
    const validHash = (value: string | undefined): string | null => value && /^[0-9a-f]{64}$/.test(value) ? value : null;
    if (parts.length === 3) {
      const [available, applied, bundleHash] = parts;
      return {
        available: available === "1",
        applied: applied === "1",
        profile,
        bundleHash: validHash(bundleHash),
        appliedHash: null,
        drift: applied === "1" ? "none" : "not_applied",
        sudoersFile: null,
        sudoersHash: null,
        backupId: null,
        conflicts: [],
      };
    }
    const [available = "", applied = "", drift = "not_applied", bundleHash = "", appliedHash = "", sudoersFile = "", sudoersHash = "", backupId = "", conflicts = ""] = parts;
    const safePath = (value: string): string | null => value.startsWith("/etc/sudoers.d/") && !value.includes("..") && value.length <= 300 ? value : null;
    const conflictList = conflicts === "-" ? [] : conflicts.split(",")
      .filter((item) => item.startsWith("/") && !item.includes("..") && item.length <= 300)
      .slice(0, 50);
    return {
      available: available === "1",
      applied: applied === "1",
      profile,
      bundleHash: validHash(bundleHash),
      appliedHash: validHash(appliedHash),
      drift: /^[a-z_]{1,40}$/.test(drift) ? drift : "unknown",
      sudoersFile: safePath(sudoersFile),
      sudoersHash: validHash(sudoersHash),
      backupId: backupId && /^bootstrap-[A-Za-z0-9-]{1,120}$/.test(backupId) ? backupId : null,
      conflicts: conflictList,
    };
  }

  async getLinuxBootstrapState(server: ServerRecord, credentials: ServerCredentials, profile: "helpers" | "base", user: string): Promise<LinuxBootstrapState> {
    const safe = this.validateLinuxBootstrap(profile, user);
    return this.parseLinuxBootstrapState(
      await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-bootstrap-helper state ${safe.profile} ${safe.user} 2>/dev/null || true`),
      safe.profile,
    );
  }

  async applyLinuxBootstrapProfile(server: ServerRecord, credentials: ServerCredentials, profile: "helpers" | "base", user: string): Promise<LinuxBootstrapState> {
    const safe = this.validateLinuxBootstrap(profile, user);
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-bootstrap-helper apply ${safe.profile} ${safe.user}`, { timeoutMs: 600_000 });
    return this.getLinuxBootstrapState(server, credentials, safe.profile, safe.user);
  }

  async rollbackLinuxBootstrapProfile(server: ServerRecord, credentials: ServerCredentials, profile: "helpers" | "base", user: string, previousBackupId: string | null): Promise<void> {
    const safe = this.validateLinuxBootstrap(profile, user);
    const previous = previousBackupId && /^bootstrap-[A-Za-z0-9-]{1,120}$/.test(previousBackupId) ? previousBackupId : "-";
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-bootstrap-helper rollback ${safe.profile} ${safe.user} ${previous}`, { timeoutMs: 600_000 });
  }

  private validateLinuxRepositoryId(repositoryId: string): string {
    if (typeof repositoryId !== "string" || !/^[A-Za-z0-9._-]{1,80}:[A-Za-z0-9._-]{1,80}$/.test(repositoryId)) {
      throw new Error("El identificador de repositorio no es válido");
    }
    return repositoryId;
  }

  private parseLinuxRepositoryState(raw: string, repositoryId: string): LinuxRepositoryState {
    const [available, exists, enabled, encodedFile] = (raw.trim().split(/\r?\n/).pop() ?? "").split("|");
    let file: string | null = null;
    if (encodedFile) {
      try {
        const decoded = Buffer.from(encodedFile, "base64").toString("utf8");
        if (decoded.startsWith("/") && !decoded.includes("..")) file = decoded.slice(0, 300);
      } catch {
        file = null;
      }
    }
    return {
      available: available === "1",
      exists: exists === "1",
      enabled: enabled === "1",
      id: repositoryId,
      file,
    };
  }

  async getLinuxRepositoryState(server: ServerRecord, credentials: ServerCredentials, repositoryId: string): Promise<LinuxRepositoryState> {
    const safeId = this.validateLinuxRepositoryId(repositoryId);
    return this.parseLinuxRepositoryState(
      await this.execute(server, credentials, `sudo -n ${LINUX_REPO_HELPER} state ${shellQuote(safeId)} 2>/dev/null || true`),
      safeId,
    );
  }

  async setLinuxRepositoryState(server: ServerRecord, credentials: ServerCredentials, repositoryId: string, enabled: boolean): Promise<LinuxRepositoryState> {
    const safeId = this.validateLinuxRepositoryId(repositoryId);
    if (typeof enabled !== "boolean") throw new Error("El estado del repositorio no es válido");
    await this.execute(server, credentials, `sudo -n ${LINUX_REPO_HELPER} set ${shellQuote(safeId)} ${enabled ? "1" : "0"}`, { timeoutMs: 30_000 });
    return this.getLinuxRepositoryState(server, credentials, safeId);
  }

  async getLinuxHardeningInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxHardeningInventory> {
    return parseLinuxHardeningInventory(await this.execute(server, credentials, LINUX_HARDENING_INVENTORY_COMMAND));
  }

  async getLinuxAppsInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxAppsInventory> {
    return parseLinuxAppsInventory(await this.execute(server, credentials, LINUX_APPS_INVENTORY_COMMAND));
  }

  async getLinuxTlsInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxTlsInventory> {
    const certificates = await this.listCertificates(server, credentials);
    const raw = await this.execute(server, credentials, LINUX_TLS_LISTENERS_COMMAND);
    return { supported: true, certificates, listeners: parseLinuxTlsListeners(raw) };
  }

  private validateTlsName(name: string): string {
    if (typeof name !== "string" || !/^[a-z0-9][a-z0-9_-]{0,47}$/.test(name)) throw new Error("El nombre TLS no es válido");
    return name;
  }

  private parseTlsCertificateState(raw: string, _name: string): LinuxTlsCertificateState {
    const [available, present, sha] = (raw.trim().split(/\r?\n/).pop() ?? "").split("|");
    return {
      available: available === "1",
      present: present === "1",
      sha256: sha && /^[0-9a-f]{64}$/.test(sha) ? sha : null,
    };
  }

  async getLinuxTlsCertificateState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxTlsCertificateState> {
    const safe = this.validateTlsName(name);
    return this.parseTlsCertificateState(await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-tls-helper state ${safe} 2>/dev/null || true`), safe);
  }

  async deployLinuxTlsCertificate(server: ServerRecord, credentials: ServerCredentials, name: string, certificate: string, privateKey: string): Promise<LinuxTlsCertificateState> {
    const safe = this.validateTlsName(name);
    if (typeof certificate !== "string" || certificate.length > 20000 || !certificate.includes("-----BEGIN CERTIFICATE-----") || !certificate.includes("-----END CERTIFICATE-----")) throw new Error("El certificado PEM no es válido");
    if (typeof privateKey !== "string" || privateKey.length > 20000 || !/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(privateKey) || !privateKey.includes("-----END")) throw new Error("La clave privada PEM no es válida");
    const id = randomUUID();
    const tmpCert = `/tmp/infraops-tls-${id}.crt`;
    const tmpKey = `/tmp/infraops-tls-${id}.key`;
    try {
      await runSftp(server, credentials, async (sftp) => {
        await callbackDone((callback) => sftp.writeFile(tmpCert, Buffer.from(certificate, "utf8"), { mode: 0o600 }, callback));
        await callbackDone((callback) => sftp.writeFile(tmpKey, Buffer.from(privateKey, "utf8"), { mode: 0o600 }, callback));
      });
      await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-tls-helper install ${safe} ${tmpCert} ${tmpKey}`, { timeoutMs: 30_000 });
    } finally {
      await this.execute(server, credentials, `rm -f ${tmpCert} ${tmpKey} 2>/dev/null || true`).catch(() => undefined);
    }
    return this.getLinuxTlsCertificateState(server, credentials, safe);
  }

  async restoreLinuxTlsCertificate(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxTlsCertificateState> {
    const safe = this.validateTlsName(name);
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-tls-helper restore ${safe}`, { timeoutMs: 30_000 });
    return this.getLinuxTlsCertificateState(server, credentials, safe);
  }

  async reloadLinuxAppService(server: ServerRecord, credentials: ServerCredentials, service: LinuxAppServiceName, action: "reload" | "restart"): Promise<LinuxAppServiceState> {
    const inventory = await this.getLinuxAppsInventory(server, credentials);
    const state = inventory.services.find((item) => item.service === service);
    if (!state?.installed || !state.unit) throw new Error("El servicio de aplicación no está instalado");
    if (!/^[A-Za-z0-9_.@:-]{1,120}\.(service)$/.test(state.unit)) throw new Error("Unidad systemd no válida");
    await this.execute(server, credentials, `sudo -n ${LINUX_APPS_HELPER} ${action} ${state.unit}`, { timeoutMs: 60_000 });
    const fresh = await this.execute(server, credentials, LINUX_APPS_INVENTORY_COMMAND);
    return parseLinuxAppServiceState(fresh, service);
  }

  async getLinuxBackupState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxBackupState> {
    const safe = this.validateBackupName(name);
    return parseLinuxBackupState(await this.execute(server, credentials, `sudo -n ${LINUX_BACKUP_HELPER} state ${safe} 2>/dev/null || true`), safe);
  }

  async createLinuxBackup(server: ServerRecord, credentials: ServerCredentials, name: string, profile: "configs" | "web"): Promise<LinuxBackupState> {
    const safe = this.validateBackupName(name);
    if (profile !== "configs" && profile !== "web") throw new Error("El perfil de backup no es válido");
    await this.execute(server, credentials, `sudo -n ${LINUX_BACKUP_HELPER} create ${safe} ${profile}`, { timeoutMs: 180_000 });
    return this.getLinuxBackupState(server, credentials, safe);
  }

  async removeLinuxBackup(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxBackupState> {
    const safe = this.validateBackupName(name);
    await this.execute(server, credentials, `sudo -n ${LINUX_BACKUP_HELPER} remove ${safe}`, { timeoutMs: 30_000 });
    return this.getLinuxBackupState(server, credentials, safe);
  }

  async verifyLinuxBackup(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxBackupState> {
    const safe = this.validateBackupName(name);
    await this.execute(server, credentials, `sudo -n ${LINUX_BACKUP_HELPER} verify ${safe}`, { timeoutMs: 60_000 });
    return this.getLinuxBackupState(server, credentials, safe);
  }

  async restoreLinuxBackup(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxBackupState> {
    const safe = this.validateBackupName(name);
    await this.execute(server, credentials, `sudo -n ${LINUX_BACKUP_HELPER} restore ${safe}`, { timeoutMs: 180_000 });
    return this.getLinuxBackupState(server, credentials, safe);
  }

  private validateLinuxFirewallPortRule(rule: LinuxFirewallPortRule): LinuxFirewallPortRule {
    if (!rule || typeof rule !== "object") throw new Error("La regla de firewall no es válida");
    if (!Number.isInteger(rule.port) || rule.port < 1 || rule.port > 65535) {
      throw new Error("El puerto de firewall debe ser un entero entre 1 y 65535");
    }
    if (rule.protocol !== "tcp" && rule.protocol !== "udp") {
      throw new Error("El protocolo de firewall debe ser tcp o udp");
    }
    return { port: rule.port, protocol: rule.protocol };
  }

  private async detectLinuxFirewallBackend(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxFirewallBackend | null> {
    const raw = await this.execute(
      server,
      credentials,
      "sudo -n /usr/local/sbin/infraops-firewall-helper backend 2>/dev/null || true",
    );
    const backend = raw.trim().split(/\r?\n/).pop()?.trim();
    return backend === "ufw" || backend === "firewalld" ? backend : null;
  }

  async getLinuxFirewallPortState(server: ServerRecord, credentials: ServerCredentials, rule: LinuxFirewallPortRule): Promise<LinuxFirewallPortState> {
    const safeRule = this.validateLinuxFirewallPortRule(rule);
    const backend = await this.detectLinuxFirewallBackend(server, credentials);
    if (!backend) throw new Error("El servidor Linux no tiene ufw ni firewalld instalados");
    const raw = await this.execute(
      server,
      credentials,
      `sudo -n /usr/local/sbin/infraops-firewall-helper port-read ${safeRule.port} ${safeRule.protocol} 2>/dev/null || true`,
    );
    if (backend === "ufw") return { ...safeRule, backend, ...parseUfwPortRuleState(raw, safeRule) };
    return { ...safeRule, backend, ...parseFirewalldPortRuleState(raw) };
  }

  async setLinuxFirewallPortState(server: ServerRecord, credentials: ServerCredentials, rule: LinuxFirewallPortRule, present: boolean): Promise<LinuxFirewallPortState> {
    const safeRule = this.validateLinuxFirewallPortRule(rule);
    if (typeof present !== "boolean") throw new Error("El estado solicitado de firewall no es válido");
    const backend = await this.detectLinuxFirewallBackend(server, credentials);
    if (!backend) throw new Error("El servidor Linux no tiene ufw ni firewalld instalados");
    await this.execute(
      server,
      credentials,
      `sudo -n /usr/local/sbin/infraops-firewall-helper port-set ${safeRule.port} ${safeRule.protocol} ${present ? "1" : "0"}`,
    );
    return this.getLinuxFirewallPortState(server, credentials, safeRule);
  }

  private validateLinuxPackageName(packageName: string): string {
    if (typeof packageName !== "string" || !isValidLinuxPackageName(packageName)) {
      throw new Error("El nombre de paquete no es válido");
    }
    return packageName;
  }

  private async detectLinuxPackageManager(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxPackageManager> {
    const raw = await this.execute(
      server,
      credentials,
      "if command -v apt-get >/dev/null 2>&1; then printf 'apt\\n'; elif command -v dnf >/dev/null 2>&1; then printf 'dnf\\n'; elif command -v yum >/dev/null 2>&1; then printf 'yum\\n'; elif command -v zypper >/dev/null 2>&1; then printf 'zypper\\n'; fi",
    );
    const manager = raw.trim().split(/\r?\n/).pop()?.trim();
    if (manager === "apt" || manager === "dnf" || manager === "yum" || manager === "zypper") return manager;
    throw new Error("El servidor no tiene un gestor de paquetes soportado (apt, dnf, yum o zypper)");
  }

  async getLinuxPackageState(server: ServerRecord, credentials: ServerCredentials, packageName: string): Promise<LinuxPackageState> {
    const name = this.validateLinuxPackageName(packageName);
    const manager = await this.detectLinuxPackageManager(server, credentials);
    if (manager === "apt") {
      const raw = await this.execute(server, credentials, `dpkg-query -W -f='\${Status}|\${Version}\\n' -- ${shellQuote(name)} 2>/dev/null || true`);
      const line = raw.split(/\r?\n/).map((item) => item.trim()).find(Boolean) ?? "";
      const [status = "", version = ""] = line.split("|");
      const installed = /^install ok installed\b/i.test(status);
      return { packageName: name, manager, installed, version: installed && version ? version : null };
    }
    const raw = await this.execute(server, credentials, `rpm -q --quiet ${shellQuote(name)} 2>/dev/null && rpm -q --qf '%{VERSION}-%{RELEASE}\\n' ${shellQuote(name)} 2>/dev/null || true`);
    const version = raw.trim().split(/\r?\n/).find(Boolean)?.trim() || null;
    return { packageName: name, manager, installed: Boolean(version), version };
  }

  async setLinuxPackageState(server: ServerRecord, credentials: ServerCredentials, packageName: string, installed: boolean): Promise<LinuxPackageState> {
    const name = this.validateLinuxPackageName(packageName);
    if (typeof installed !== "boolean") throw new Error("El estado solicitado del paquete no es válido");
    const current = await this.getLinuxPackageState(server, credentials, name);
    if (current.installed === installed) return current;
    await this.execute(
      server,
      credentials,
      `sudo -n /usr/local/sbin/infraops-package-helper ${installed ? "install" : "remove"} ${name}`,
      { timeoutMs: 240_000 },
    );
    return this.getLinuxPackageState(server, credentials, name);
  }

  private async readLinuxSecurityUpdates(server: ServerRecord, credentials: ServerCredentials, manager: LinuxPackageManager): Promise<LinuxSecurityUpdatesState> {
    let raw: string;
    if (manager === "apt") {
      raw = await this.execute(
        server,
        credentials,
        "LC_ALL=C apt-get -s upgrade 2>/dev/null | grep -E '^Inst .*security' | head -n 200 || true",
      );
      const updates = raw.split(/\r?\n/).map((line) => {
        const match = /^Inst\s+(\S+)(?:\s+\[([^\]]+)\])?\s+\(([^\s]+)\s+([^)]*)\)/.exec(line.trim());
        if (!match) return null;
        const name = match[1] ?? "";
        const repository = (match[4] ?? "").replace(/\s*\[[^\]]+\]\s*$/, "").trim();
        if (!isValidLinuxPackageName(name) || !/security/i.test(repository)) return null;
        return {
          name,
          currentVersion: match[2]?.trim() || null,
          availableVersion: match[3] || null,
          repository: repository || null,
        };
      }).filter((item): item is NonNullable<typeof item> => item !== null).slice(0, 200);
      return { manager, updates };
    }
    if (manager === "zypper") {
      raw = await this.execute(server, credentials, "LC_ALL=C zypper -q list-patches --category security 2>/dev/null || true");
      const updates = raw.split(/\r?\n/).flatMap((line) => {
        if (!line.includes("|")) return [];
        const fields = line.split("|").map((part) => part.trim());
        if (fields.length < 6) return [];
        const [repository = "", name = "", version = "", category = "", status = ""] = fields;
        if (!name || name === "Name" || /^-+$/.test(name) || category.toLowerCase() !== "security" || status.toLowerCase() !== "needed") return [];
        return [{ name, currentVersion: null, availableVersion: version || null, repository: repository || null }];
      }).slice(0, 200);
      return { manager, updates: parseLinuxSecurityUpdates(updates.map((item) => [item.name, "", item.availableVersion ?? "", item.repository ?? ""].join("|")).join("\n")) };
    }
    const binary = manager === "dnf" ? "dnf" : "yum";
    raw = await this.execute(server, credentials, `LC_ALL=C ${binary} -q check-update --security 2>/dev/null | head -n 200 || true`);
    const lines = raw.split(/\r?\n/).flatMap((line) => {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 3) return [];
      const [rawName = "", availableVersion = "", repository = ""] = parts;
      if (!rawName || /^(Obsoleting|Security|Last|Loaded|Loading|Updating|Metadata)/i.test(rawName)) return [];
      const name = stripRpmArchitecture(rawName);
      return [`${name}||${availableVersion}|${repository}`];
    }).join("\n");
    return { manager, updates: parseLinuxSecurityUpdates(lines) };
  }

  async getLinuxSecurityUpdates(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSecurityUpdatesState> {
    const manager = await this.detectLinuxPackageManager(server, credentials);
    return this.readLinuxSecurityUpdates(server, credentials, manager);
  }

  async applyLinuxSecurityUpdates(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSecurityUpdatesState> {
    const manager = await this.detectLinuxPackageManager(server, credentials);
    if (manager === "apt") {
      const current = await this.readLinuxSecurityUpdates(server, credentials, manager);
      const names = current.updates.map((update) => update.name).filter(isValidLinuxPackageName);
      if (names.length > 0) {
        await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-package-helper security-update ${names.join(" ")}`, { timeoutMs: 840_000 });
      }
    } else {
      await this.execute(server, credentials, "sudo -n /usr/local/sbin/infraops-package-helper security-update", { timeoutMs: 840_000 });
    }
    return this.readLinuxSecurityUpdates(server, credentials, manager);
  }

  private async readLinuxPackageCacheState(server: ServerRecord, credentials: ServerCredentials, manager: LinuxPackageManager): Promise<LinuxPackageCacheState> {
    const cacheDir = manager === "apt" ? "/var/cache/apt/archives" : manager === "zypper" ? "/var/cache/zypp/packages" : manager === "dnf" ? "/var/cache/dnf" : "/var/cache/yum";
    const findExpression = manager === "apt" ? "-maxdepth 1 -type f -name '*.deb'" : "-type f -name '*.rpm'";
    const raw = await this.execute(server, credentials, `find ${shellQuote(cacheDir)} ${findExpression} -print -quit 2>/dev/null | grep -q . && printf 'populated\\n' || printf 'empty\\n'`);
    return { manager, populated: raw.trim().split(/\r?\n/).pop()?.trim() === "populated" };
  }

  async getLinuxPackageCacheState(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxPackageCacheState> {
    const manager = await this.detectLinuxPackageManager(server, credentials);
    return this.readLinuxPackageCacheState(server, credentials, manager);
  }

  async cleanLinuxPackageCache(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxPackageCacheState> {
    const manager = await this.detectLinuxPackageManager(server, credentials);
    await this.execute(server, credentials, "sudo -n /usr/local/sbin/infraops-package-helper clean-cache", { timeoutMs: 100_000 });
    return this.readLinuxPackageCacheState(server, credentials, manager);
  }

  private validateLinuxUserOrGroupName(value: string, label: string): string {
    if (typeof value !== "string" || !/^[a-z_][a-z0-9_-]{0,31}$/.test(value)) {
      throw new Error(`El nombre de ${label} no es válido`);
    }
    return value;
  }

  private validateLinuxShell(shell: string): string {
    if (typeof shell !== "string" || !/^\/(?:usr\/)?s?bin\/[A-Za-z0-9._-]+$/.test(shell)) {
      throw new Error("El shell indicado no es válido");
    }
    return shell;
  }

  async getLinuxUserState(server: ServerRecord, credentials: ServerCredentials, userName: string): Promise<LinuxUserState> {
    const name = this.validateLinuxUserOrGroupName(userName, "usuario");
    const raw = await this.execute(server, credentials, `getent passwd ${shellQuote(name)} 2>/dev/null || true`);
    const line = raw.split(/\r?\n/).find((item) => item.trim()) ?? "";
    if (!line.trim()) {
      return { userName: name, exists: false, uid: null, gid: null, home: null, shell: null, locked: null, isSystem: false };
    }
    const fields = line.trim().split(":");
    const uid = Number(fields[2]);
    const gid = Number(fields[3]);
    const statusRaw = await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-access-helper user-status ${name} 2>/dev/null || true`);
    const status = statusRaw.trim().split(/\s+/)[1];
    const locked = status === "L" ? true : status === "P" || status === "NP" ? false : null;
    return {
      userName: name,
      exists: true,
      uid: Number.isInteger(uid) ? uid : null,
      gid: Number.isInteger(gid) ? gid : null,
      home: fields[5] || null,
      shell: fields[6] || null,
      locked,
      isSystem: Number.isInteger(uid) && uid < 1000,
    };
  }

  async createLinuxUser(server: ServerRecord, credentials: ServerCredentials, input: { userName: string; shell: string; createHome: boolean }): Promise<LinuxUserState> {
    const name = this.validateLinuxUserOrGroupName(input.userName, "usuario");
    const shell = this.validateLinuxShell(input.shell);
    if (typeof input.createHome !== "boolean") throw new Error("El parámetro createHome no es válido");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-access-helper user-create ${name} ${input.createHome ? "m" : "M"} ${shellQuote(shell)}`);
    return this.getLinuxUserState(server, credentials, name);
  }

  async deleteLinuxUser(server: ServerRecord, credentials: ServerCredentials, userName: string, removeHome: boolean): Promise<LinuxUserState> {
    const name = this.validateLinuxUserOrGroupName(userName, "usuario");
    if (typeof removeHome !== "boolean") throw new Error("El parámetro removeHome no es válido");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-access-helper user-delete ${name} ${removeHome ? "1" : "0"}`);
    return this.getLinuxUserState(server, credentials, name);
  }

  async setLinuxUserLocked(server: ServerRecord, credentials: ServerCredentials, userName: string, locked: boolean): Promise<LinuxUserState> {
    const name = this.validateLinuxUserOrGroupName(userName, "usuario");
    if (typeof locked !== "boolean") throw new Error("El estado de bloqueo no es válido");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-access-helper user-lock ${name} ${locked ? "1" : "0"}`);
    return this.getLinuxUserState(server, credentials, name);
  }

  async setLinuxUserShell(server: ServerRecord, credentials: ServerCredentials, userName: string, shell: string): Promise<LinuxUserState> {
    const name = this.validateLinuxUserOrGroupName(userName, "usuario");
    const safeShell = this.validateLinuxShell(shell);
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-access-helper user-shell ${name} ${shellQuote(safeShell)}`);
    return this.getLinuxUserState(server, credentials, name);
  }

  async getLinuxGroupState(server: ServerRecord, credentials: ServerCredentials, groupName: string): Promise<LinuxGroupState> {
    const name = this.validateLinuxUserOrGroupName(groupName, "grupo");
    const raw = await this.execute(server, credentials, `getent group ${shellQuote(name)} 2>/dev/null || true`);
    const line = raw.split(/\r?\n/).find((item) => item.trim()) ?? "";
    if (!line.trim()) return { groupName: name, exists: false, gid: null, members: [], isSystem: false };
    const fields = line.trim().split(":");
    const gid = Number(fields[2]);
    const members = (fields[3] ?? "").split(",").map((item) => item.trim()).filter(Boolean).slice(0, 200);
    return { groupName: name, exists: true, gid: Number.isInteger(gid) ? gid : null, members, isSystem: Number.isInteger(gid) && gid < 1000 };
  }

  async createLinuxGroup(server: ServerRecord, credentials: ServerCredentials, groupName: string): Promise<LinuxGroupState> {
    const name = this.validateLinuxUserOrGroupName(groupName, "grupo");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-access-helper group-create ${name}`);
    return this.getLinuxGroupState(server, credentials, name);
  }

  async deleteLinuxGroup(server: ServerRecord, credentials: ServerCredentials, groupName: string): Promise<LinuxGroupState> {
    const name = this.validateLinuxUserOrGroupName(groupName, "grupo");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-access-helper group-delete ${name}`);
    return this.getLinuxGroupState(server, credentials, name);
  }

  async setLinuxGroupMember(server: ServerRecord, credentials: ServerCredentials, groupName: string, userName: string, member: boolean): Promise<LinuxGroupState> {
    const group = this.validateLinuxUserOrGroupName(groupName, "grupo");
    const user = this.validateLinuxUserOrGroupName(userName, "usuario");
    if (typeof member !== "boolean") throw new Error("El estado de membresía no es válido");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-access-helper group-member ${member ? "add" : "remove"} ${user} ${group}`);
    return this.getLinuxGroupState(server, credentials, group);
  }

  private validateLinuxSshDirective(directive: string): string {
    if (typeof directive !== "string" || !/^(permitrootlogin|passwordauthentication|pubkeyauthentication|permitemptypasswords|x11forwarding|maxauthtries|clientaliveinterval|clientalivecountmax)$/.test(directive)) {
      throw new Error("La directiva SSH no está permitida");
    }
    return directive;
  }

  private linuxSshDropInPath(directive: string): string {
    return `/etc/ssh/sshd_config.d/99-infraops-${directive}.conf`;
  }

  async getLinuxSshDirectiveState(server: ServerRecord, credentials: ServerCredentials, directive: string): Promise<LinuxSshDirectiveState> {
    const safeDirective = this.validateLinuxSshDirective(directive);
    const raw = await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-ssh-helper directives 2>/dev/null | grep -i '^${safeDirective} ' || true`);
    const line = raw.split(/\r?\n/).find((item) => item.trim()) ?? "";
    const value = line.trim().split(/\s+/).slice(1).join(" ");
    const path = this.linuxSshDropInPath(safeDirective);
    const contentRaw = await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-ssh-helper dropin-read ${safeDirective} 2>/dev/null || true`);
    return { directive: safeDirective, value, dropInFile: path, dropInContent: contentRaw.length > 0 ? contentRaw : null };
  }

  async setLinuxSshDropIn(server: ServerRecord, credentials: ServerCredentials, directive: string, content: string | null): Promise<LinuxSshDirectiveState> {
    const safeDirective = this.validateLinuxSshDirective(directive);
    if (content === null) {
      await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-ssh-helper dropin-remove ${safeDirective}`);
    } else {
      if (typeof content !== "string" || content.length > 1000 || content.includes("\u0000")) {
        throw new Error("El contenido de configuración SSH no es válido");
      }
      const encoded = Buffer.from(content, "utf8").toString("base64");
      await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-ssh-helper dropin-write ${safeDirective} ${shellQuote(encoded)}`);
    }
    await this.execute(server, credentials, "sudo -n /usr/local/sbin/infraops-ssh-helper test");
    await this.execute(server, credentials, "sudo -n /usr/local/sbin/infraops-service-helper reload ssh.service 2>/dev/null || sudo -n /usr/local/sbin/infraops-service-helper reload sshd.service");
    return this.getLinuxSshDirectiveState(server, credentials, safeDirective);
  }

  async getLinuxSshConfig(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSshConfigInventory> {
    const raw = await this.execute(
      server,
      credentials,
      "sudo -n /usr/local/sbin/infraops-ssh-helper directives 2>/dev/null || true",
    );
    const effective: Record<string, string> = {};
    for (const line of raw.split(/\r?\n/)) {
      const [key, ...rest] = line.trim().split(/\s+/);
      if (!key || rest.length === 0) continue;
      effective[key.toLowerCase()] = rest.join(" ");
    }
    const hostKeyRaw = await this.execute(
      server,
      credentials,
      "for f in /etc/ssh/ssh_host_*_key.pub; do [ -f \"$f\" ] && ssh-keygen -lf \"$f\" 2>/dev/null; done | head -n 20",
    );
    const hostKeyFingerprints = hostKeyRaw.split(/\r?\n/).map((item) => item.trim().slice(0, 300)).filter(Boolean).slice(0, 20);
    return { supported: true, effective, hostKeyFingerprints };
  }

  private validateLinuxWebService(service: string): LinuxWebServiceName {
    if (service !== "nginx" && service !== "apache2" && service !== "httpd" && service !== "haproxy" && service !== "caddy") {
      throw new Error("El servicio web no está en la allowlist");
    }
    return service;
  }

  private linuxWebTestCommand(service: LinuxWebServiceName): string {
    return `sudo -n /usr/local/sbin/infraops-web-config-helper test ${service} 2>&1`;
  }

  private linuxWebVersionCommand(service: LinuxWebServiceName): string {
    if (service === "nginx") return "nginx -v 2>&1 | head -n 1";
    if (service === "apache2") return "apache2 -v 2>/dev/null | head -n 1";
    if (service === "httpd") return "httpd -v 2>&1 | head -n 1";
    if (service === "haproxy") return "haproxy -v 2>&1 | head -n 1";
    return "caddy version 2>&1 | head -n 1";
  }

  async getLinuxWebServiceState(server: ServerRecord, credentials: ServerCredentials, service: LinuxWebServiceName): Promise<LinuxWebServiceState> {
    const safeService = this.validateLinuxWebService(service);
    const binary = safeService === "apache2" ? "apache2" : safeService;
    const loadRaw = await this.execute(
      server,
      credentials,
      `command -v ${binary} >/dev/null 2>&1 && systemctl show -p LoadState --value ${safeService} 2>/dev/null || true`,
    );
    const installed = loadRaw.trim() === "loaded";
    if (!installed) {
      return { service: safeService, unit: safeService, installed: false, active: false, version: null, configTestOk: null, configTestMessage: null };
    }
    const active = (await this.execute(server, credentials, `systemctl is-active ${safeService} 2>/dev/null || true`)).trim() === "active";
    const versionRaw = await this.execute(server, credentials, this.linuxWebVersionCommand(safeService));
    const version = versionRaw.trim().split(/\r?\n/)[0]?.slice(0, 200) || null;
    let configTestOk: boolean | null = null;
    let configTestMessage: string | null = null;
    try {
      const testCommand = this.linuxWebTestCommand(safeService);
      const raw = await this.execute(
        server,
        credentials,
        `if ${testCommand}; then printf '\\n__INFRAOPS_TEST__=ok\\n'; else printf '\\n__INFRAOPS_TEST__=failed\\n'; fi`,
      );
      const match = /__INFRAOPS_TEST__=(ok|failed)/.exec(raw);
      if (match) {
        configTestOk = match[1] === "ok";
        const message = raw.replace(/\n?__INFRAOPS_TEST__=(?:ok|failed)\s*$/, "").trim();
        configTestMessage = message ? message.slice(0, 500) : null;
      }
    } catch (error) {
      configTestOk = false;
      configTestMessage = error instanceof Error ? error.message.slice(0, 500) : "Error al validar la configuración";
    }
    return { service: safeService, unit: safeService, installed, active, version, configTestOk, configTestMessage };
  }

  async applyLinuxWebServiceAction(server: ServerRecord, credentials: ServerCredentials, service: LinuxWebServiceName, action: "reload" | "restart"): Promise<LinuxWebServiceState> {
    const safeService = this.validateLinuxWebService(service);
    if (action !== "reload" && action !== "restart") throw new Error("La acción del servicio web no es válida");
    const state = await this.getLinuxWebServiceState(server, credentials, safeService);
    if (!state.installed) throw new Error(`El servicio web ${safeService} no está instalado`);
    if (state.configTestOk !== true) throw new Error(`La configuración de ${safeService} no es válida: ${state.configTestMessage ?? "sin detalle"}`);
    try {
      await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-service-helper ${action} ${safeService}.service`);
    } catch (error) {
      if (safeService !== "caddy" || action !== "reload") throw error;
      await this.execute(server, credentials, "sudo -n /usr/local/sbin/infraops-service-helper restart caddy.service");
    }
    return this.getLinuxWebServiceState(server, credentials, safeService);
  }

  private validateLinuxWebSiteServer(webServer: string): LinuxWebSiteServer {
    if (webServer !== "nginx" && webServer !== "apache2" && webServer !== "httpd") throw new Error("El servidor de sitios debe ser nginx, apache2 o httpd");
    return webServer;
  }

  private validateLinuxWebSiteName(siteName: string): string {
    if (typeof siteName !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$/.test(siteName) || siteName.includes("..")) {
      throw new Error("El nombre del sitio no es válido");
    }
    return siteName;
  }

  private linuxWebSitePaths(webServer: LinuxWebSiteServer, siteName: string): { available: string; enabled: string } {
    if (webServer === "nginx") {
      return { available: `/etc/nginx/sites-available/${siteName}`, enabled: `/etc/nginx/sites-enabled/${siteName}` };
    }
    if (webServer === "httpd") {
      return { available: `/etc/httpd/conf.d-available/${siteName}.conf`, enabled: `/etc/httpd/conf.d/${siteName}.conf` };
    }
    return { available: `/etc/apache2/sites-available/${siteName}.conf`, enabled: `/etc/apache2/sites-enabled/${siteName}.conf` };
  }

  async getLinuxWebSiteState(server: ServerRecord, credentials: ServerCredentials, webServer: LinuxWebSiteServer, siteName: string): Promise<LinuxWebSiteState> {
    const safeServer = this.validateLinuxWebSiteServer(webServer);
    const safeName = this.validateLinuxWebSiteName(siteName);
    const paths = this.linuxWebSitePaths(safeServer, safeName);
    const raw = await this.execute(server, credentials, `test -e ${paths.available} && printf 'available\\n' || true; test -e ${paths.enabled} && printf 'enabled\\n' || true`);
    const lines = raw.split(/\r?\n/).map((item) => item.trim());
    const service = await this.getLinuxWebServiceState(server, credentials, safeServer);
    return { webServer: safeServer, siteName: safeName, available: lines.includes("available"), enabled: lines.includes("enabled"), service };
  }

  async setLinuxWebSiteEnabled(server: ServerRecord, credentials: ServerCredentials, webServer: LinuxWebSiteServer, siteName: string, enabled: boolean): Promise<LinuxWebSiteState> {
    const safeServer = this.validateLinuxWebSiteServer(webServer);
    const safeName = this.validateLinuxWebSiteName(siteName);
    if (typeof enabled !== "boolean") throw new Error("El estado del sitio no es válido");
    const current = await this.getLinuxWebSiteState(server, credentials, safeServer, safeName);
    if (!current.available) throw new Error("El sitio no existe en sites-available");
    if (!current.service.installed) throw new Error(`El servicio web ${safeServer} no está instalado`);
    if (!current.service.active && enabled) throw new Error(`El servicio web ${safeServer} no está activo`);
    if (safeServer === "nginx") {
      await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-nginx-site ${enabled ? "enable" : "disable"} ${safeName}`);
    } else if (safeServer === "httpd") {
      await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-httpd-site ${enabled ? "enable" : "disable"} ${safeName}`);
    } else {
      await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-web-config-helper a2site ${enabled ? "enable" : "disable"} ${safeName}`);
    }
    const changed = await this.getLinuxWebSiteState(server, credentials, safeServer, safeName);
    if (changed.service.configTestOk !== true) {
      throw new Error(`La configuración de ${safeServer} no es válida: ${changed.service.configTestMessage ?? "sin detalle"}`);
    }
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-service-helper reload ${safeServer}.service`);
    return this.getLinuxWebSiteState(server, credentials, safeServer, safeName);
  }

  async createLinuxWebSite(server: ServerRecord, credentials: ServerCredentials, input: LinuxWebSiteCreateInput): Promise<LinuxWebSiteState> {
    const safeServer = this.validateLinuxWebSiteServer(input.webServer);
    const safeName = this.validateLinuxWebSiteName(input.siteName);
    if (!Number.isInteger(input.port) || input.port < 1 || input.port > 65535) throw new Error("El puerto del sitio no es válido");
    if (!/^[A-Za-z0-9*_.-]{1,253}$/.test(input.serverName)) throw new Error("El serverName no es válido");
    if (!/^\/[A-Za-z0-9._/-]{1,511}$/.test(input.documentRoot) || input.documentRoot.split("/").some((segment) => segment === "." || segment === "..")) {
      throw new Error("La carpeta raíz del sitio no es válida");
    }
    const service = await this.getLinuxWebServiceState(server, credentials, safeServer);
    if (!service.installed) throw new Error(`El servicio web ${safeServer} no está instalado`);
    if (!service.active) throw new Error(`El servicio web ${safeServer} no está activo`);
    if (input.tlsCertificateName !== undefined) {
      if (!/^[a-z0-9][a-z0-9_-]{0,47}$/.test(input.tlsCertificateName)) throw new Error("El nombre del certificado TLS no es válido");
      const certFile = `/etc/ssl/infraops/${input.tlsCertificateName}.crt`;
      const keyFile = `/etc/ssl/infraops/${input.tlsCertificateName}.key`;
      await this.execute(
        server,
        credentials,
        `sudo -n /usr/local/sbin/infraops-web-site create-tls ${safeServer} ${safeName} ${input.port} ${input.serverName} ${input.documentRoot} ${certFile} ${keyFile}`,
      );
    } else {
      await this.execute(
        server,
        credentials,
        `sudo -n /usr/local/sbin/infraops-web-site create ${safeServer} ${safeName} ${input.port} ${input.serverName} ${input.documentRoot}`,
      );
    }
    const created = await this.getLinuxWebSiteState(server, credentials, safeServer, safeName);
    if (!created.available) throw new Error("El helper no creó el sitio en sites-available");
    if (created.service.configTestOk !== true) {
      throw new Error(`La configuración de ${safeServer} no es válida: ${created.service.configTestMessage ?? "sin detalle"}`);
    }
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-service-helper reload ${safeServer}.service`);
    return this.getLinuxWebSiteState(server, credentials, safeServer, safeName);
  }

  async removeLinuxWebSite(server: ServerRecord, credentials: ServerCredentials, webServer: LinuxWebSiteServer, siteName: string): Promise<LinuxWebSiteState> {
    const safeServer = this.validateLinuxWebSiteServer(webServer);
    const safeName = this.validateLinuxWebSiteName(siteName);
    const current = await this.getLinuxWebSiteState(server, credentials, safeServer, safeName);
    if (!current.available && !current.enabled) return current;
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-web-site remove ${safeServer} ${safeName}`);
    const service = await this.getLinuxWebServiceState(server, credentials, safeServer);
    if (service.installed && service.active) {
      if (service.configTestOk !== true) {
        throw new Error(`La configuración de ${safeServer} no es válida tras eliminar el sitio: ${service.configTestMessage ?? "sin detalle"}`);
      }
      await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-service-helper reload ${safeServer}.service`);
    }
    return this.getLinuxWebSiteState(server, credentials, safeServer, safeName);
  }

  async prepareLinuxWebService(server: ServerRecord, credentials: ServerCredentials, service: LinuxWebServiceName, port: number): Promise<LinuxWebServiceState> {
    const safeService = this.validateLinuxWebService(service);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("El puerto del servicio web no es válido");
    const current = await this.getLinuxWebServiceState(server, credentials, safeService);
    if (!current.installed) throw new Error(`El servicio web ${safeService} no está instalado; instala primero el paquete con linux.package.install`);
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-web-engine prepare ${safeService} ${port}`, { timeoutMs: 120_000 });
    const ready = await this.getLinuxWebServiceState(server, credentials, safeService);
    if (!ready.active || ready.configTestOk !== true) {
      throw new Error(`El servicio web ${safeService} no quedó activo o su configuración no es válida: ${ready.configTestMessage ?? "sin detalle"}`);
    }
    return ready;
  }

  private validateLinuxSshPublicKey(publicKey: string): string {
    const key = publicKey.trim();
    if (key.length > 4096 || /[\r\n\u0000]/.test(key) || !/^(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-dss) [A-Za-z0-9+/]+={0,2}(?: [A-Za-z0-9@._ +-]{0,100})?$/.test(key)) {
      throw new Error("La llave pública SSH no es válida");
    }
    return key;
  }

  async getLinuxAuthorizedKeyState(server: ServerRecord, credentials: ServerCredentials, userName: string, publicKey: string): Promise<LinuxAuthorizedKeyState> {
    const user = this.validateLinuxUserOrGroupName(userName, "usuario");
    const key = this.validateLinuxSshPublicKey(publicKey);
    const userState = await this.getLinuxUserState(server, credentials, user);
    const file = `${userState.home ?? `/home/${user}`}/.ssh/authorized_keys`;
    if (!userState.exists) return { userName: user, file, present: false, userExists: false, isSystem: false };
    const encoded = Buffer.from(key, "utf8").toString("base64");
    const raw = await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-access-helper ssh-key state ${user} ${shellQuote(encoded)} 2>/dev/null || true`);
    return { userName: user, file, present: raw.trim().split(/\r?\n/).pop()?.trim() === "present", userExists: true, isSystem: userState.isSystem };
  }

  async setLinuxAuthorizedKey(server: ServerRecord, credentials: ServerCredentials, userName: string, publicKey: string, present: boolean): Promise<LinuxAuthorizedKeyState> {
    const user = this.validateLinuxUserOrGroupName(userName, "usuario");
    const key = this.validateLinuxSshPublicKey(publicKey);
    if (typeof present !== "boolean") throw new Error("El estado de la llave autorizada no es válido");
    const current = await this.getLinuxAuthorizedKeyState(server, credentials, user, key);
    if (!current.userExists) throw new Error("El usuario no existe");
    if (current.present === present) return current;
    const encoded = Buffer.from(key, "utf8").toString("base64");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-access-helper ssh-key ${present ? "add" : "remove"} ${user} ${shellQuote(encoded)}`);
    return this.getLinuxAuthorizedKeyState(server, credentials, user, key);
  }

  private validateLinuxSudoersTemplate(template: string): string {
    if (template !== "service_status" && template !== "service_reload" && template !== "log_readonly") {
      throw new Error("La plantilla de sudoers no está permitida");
    }
    return template;
  }

  async getLinuxSudoersTemplateState(server: ServerRecord, credentials: ServerCredentials, template: string, groupName: string): Promise<LinuxSudoersTemplateState> {
    const safeTemplate = this.validateLinuxSudoersTemplate(template);
    const group = this.validateLinuxUserOrGroupName(groupName, "grupo");
    const groupState = await this.getLinuxGroupState(server, credentials, group);
    const file = `/etc/sudoers.d/infraops-${safeTemplate}-${group}`;
    if (!groupState.exists) return { template: safeTemplate, groupName: group, file, present: false, groupExists: false, isSystem: false };
    const raw = await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-access-helper sudoers-template state ${safeTemplate} ${group} 2>/dev/null || true`);
    return { template: safeTemplate, groupName: group, file, present: raw.trim().split(/\r?\n/).pop()?.trim() === "present", groupExists: true, isSystem: groupState.isSystem };
  }

  async setLinuxSudoersTemplate(server: ServerRecord, credentials: ServerCredentials, template: string, groupName: string, present: boolean): Promise<LinuxSudoersTemplateState> {
    const safeTemplate = this.validateLinuxSudoersTemplate(template);
    const group = this.validateLinuxUserOrGroupName(groupName, "grupo");
    if (typeof present !== "boolean") throw new Error("El estado de la plantilla sudoers no es válido");
    const current = await this.getLinuxSudoersTemplateState(server, credentials, safeTemplate, group);
    if (!current.groupExists) throw new Error("El grupo no existe");
    if (current.present === present) return current;
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-access-helper sudoers-template ${present ? "apply" : "remove"} ${safeTemplate} ${group}`);
    return this.getLinuxSudoersTemplateState(server, credentials, safeTemplate, group);
  }

  async getLinuxSystemInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSystemInventory> {
    return parseLinuxSystemInventory(await this.execute(server, credentials, LINUX_SYSTEM_INVENTORY_COMMAND));
  }

  async getLinuxPowerState(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxPowerState> {
    const raw = await this.execute(server, credentials, "sudo -n /usr/local/sbin/infraops-power-helper state 2>/dev/null || true");
    const [kind, action, scheduledAt] = raw.trim().split(/\r?\n/).pop()?.split("|") ?? ["none"];
    if (kind !== "scheduled" || (action !== "restart" && action !== "shutdown") || !scheduledAt) {
      return { scheduled: false, action: null, scheduledAt: null };
    }
    return { scheduled: true, action, scheduledAt: Number.isFinite(Date.parse(scheduledAt)) ? scheduledAt : null };
  }

  async scheduleLinuxPower(server: ServerRecord, credentials: ServerCredentials, action: LinuxPowerAction, delaySeconds: number): Promise<LinuxPowerState> {
    if (action !== "restart" && action !== "shutdown") throw new Error("La acción de energía no es válida");
    if (!Number.isInteger(delaySeconds) || delaySeconds < 30 || delaySeconds > 3600) throw new Error("El aviso de energía debe estar entre 30 y 3600 segundos");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-power-helper schedule ${action} ${delaySeconds}`, { timeoutMs: 30_000 });
    return this.getLinuxPowerState(server, credentials);
  }

  async cancelLinuxPower(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxPowerState> {
    await this.execute(server, credentials, "sudo -n /usr/local/sbin/infraops-power-helper cancel", { timeoutMs: 30_000 });
    return this.getLinuxPowerState(server, credentials);
  }

  async getLinuxSecurityInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSecurityInventory> {
    return parseLinuxSecurityInventory(await this.execute(server, credentials, LINUX_SECURITY_INVENTORY_COMMAND));
  }

  private validateLinuxSelinuxMode(mode: string): LinuxSelinuxMode {
    if (mode !== "enforcing" && mode !== "permissive") throw new Error("El modo SELinux no es válido");
    return mode;
  }

  private validateLinuxApparmorProfile(profile: string): string {
    if (typeof profile !== "string" || profile.length < 1 || profile.length > 200 || !/^[A-Za-z0-9_./:@+-]+$/.test(profile)) {
      throw new Error("El perfil AppArmor no es válido");
    }
    return profile;
  }

  async getLinuxSelinuxModeState(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSelinuxModeState> {
    const raw = await this.execute(server, credentials, "sudo -n /usr/local/sbin/infraops-security-helper selinux-mode-state 2>/dev/null || true");
    const [available, mode] = raw.trim().split(/\r?\n/).pop()?.split("|") ?? ["0", ""];
    const parsed = mode === "enforcing" || mode === "permissive" || mode === "disabled" ? mode : null;
    return { available: available === "1", mode: parsed };
  }

  async setLinuxSelinuxMode(server: ServerRecord, credentials: ServerCredentials, mode: LinuxSelinuxMode): Promise<LinuxSelinuxModeState> {
    const safeMode = this.validateLinuxSelinuxMode(mode);
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-security-helper selinux-mode-set ${safeMode}`, { timeoutMs: 30_000 });
    return this.getLinuxSelinuxModeState(server, credentials);
  }

  async getLinuxSelinuxBooleanState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxSelinuxBooleanState> {
    if (!isAllowedLinuxSelinuxBoolean(name)) throw new Error("El booleano SELinux no está permitido");
    const raw = await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-security-helper selinux-boolean-state ${name} 2>/dev/null || true`);
    const [available, exists, value] = raw.trim().split(/\r?\n/).pop()?.split("|") ?? ["0", "0", ""];
    return { available: available === "1", exists: exists === "1", enabled: value === "on" ? true : value === "off" ? false : null };
  }

  async setLinuxSelinuxBoolean(server: ServerRecord, credentials: ServerCredentials, name: string, enabled: boolean): Promise<LinuxSelinuxBooleanState> {
    if (!isAllowedLinuxSelinuxBoolean(name)) throw new Error("El booleano SELinux no está permitido");
    if (typeof enabled !== "boolean") throw new Error("El valor del booleano SELinux no es válido");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-security-helper selinux-boolean-set ${name} ${enabled ? "on" : "off"}`, { timeoutMs: 30_000 });
    return this.getLinuxSelinuxBooleanState(server, credentials, name);
  }

  async getLinuxApparmorProfileState(server: ServerRecord, credentials: ServerCredentials, profile: string): Promise<LinuxApparmorProfileState> {
    const safeProfile = this.validateLinuxApparmorProfile(profile);
    const raw = await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-security-helper apparmor-profile-state ${shellQuote(safeProfile)} 2>/dev/null || true`);
    const [available, exists, mode, manageable] = raw.trim().split(/\r?\n/).pop()?.split("|") ?? ["0", "0", "", "0"];
    return {
      available: available === "1",
      exists: exists === "1",
      mode: mode === "enforce" || mode === "complain" ? mode : null,
      manageable: manageable === "1",
    };
  }

  async setLinuxApparmorProfileMode(server: ServerRecord, credentials: ServerCredentials, profile: string, mode: LinuxApparmorMode): Promise<LinuxApparmorProfileState> {
    const safeProfile = this.validateLinuxApparmorProfile(profile);
    if (mode !== "enforce" && mode !== "complain") throw new Error("El modo del perfil AppArmor no es válido");
    await this.execute(server, credentials, `sudo -n /usr/local/sbin/infraops-security-helper apparmor-profile-set ${shellQuote(safeProfile)} ${mode}`, { timeoutMs: 30_000 });
    return this.getLinuxApparmorProfileState(server, credentials, safeProfile);
  }

  private validateLinuxFsName(name: string, label: string): string {
    if (typeof name !== "string" || !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(name)) throw new Error(`El nombre de ${label} no es válido`);
    return name;
  }

  private validateLinuxFsRootPath(root: string, path: string): { root: string; path: string } {
    const valid = (value: string) => typeof value === "string" && value.startsWith("/") && value.length <= 4096 && !/[\u0000-\u001f\u007f]/.test(value)
      && !value.split("/").some((segment) => segment === "." || segment === "..") && !value.includes("//");
    if (!valid(root) || !valid(path) || !path.startsWith(`${root.replace(/\/+$/, "")}/`)) throw new Error("La ruta sale de la raíz permitida");
    return { root: root.replace(/\/+$/, ""), path };
  }

  async getLinuxFileAclState(server: ServerRecord, credentials: ServerCredentials, root: string, path: string): Promise<LinuxFileAclState> {
    const safe = this.validateLinuxFsRootPath(root, path);
    const raw = await this.execute(server, credentials, `sudo -n ${LINUX_FS_HELPER} acl-state ${shellQuote(safe.root)} ${shellQuote(safe.path)} 2>/dev/null || true`);
    return parseLinuxFileAclState(raw);
  }

  async setLinuxFileAcl(server: ServerRecord, credentials: ServerCredentials, root: string, path: string, entries: LinuxFileAclEntry[]): Promise<LinuxFileAclState> {
    const safe = this.validateLinuxFsRootPath(root, path);
    if (!Array.isArray(entries) || entries.length < 1 || entries.length > 20) throw new Error("La lista de ACL no es válida");
    const specs = entries.map((entry) => {
      if ((entry.type !== "user" && entry.type !== "group") || !/^[a-z_][a-z0-9_.-]{0,63}$/.test(entry.name) || !/^[r-][w-][x-]$/.test(entry.permissions)) {
        throw new Error("La entrada ACL no es válida");
      }
      return `${entry.type === "user" ? "u" : "g"}:${entry.name}:${entry.permissions}`;
    }).join(";");
    await this.execute(server, credentials, `sudo -n ${LINUX_FS_HELPER} acl-set ${shellQuote(safe.root)} ${shellQuote(safe.path)} ${shellQuote(specs)}`, { timeoutMs: 30_000 });
    return this.getLinuxFileAclState(server, credentials, safe.root, safe.path);
  }

  async restoreLinuxFileAcl(server: ServerRecord, credentials: ServerCredentials, root: string, path: string, rawBase64: string): Promise<LinuxFileAclState> {
    const safe = this.validateLinuxFsRootPath(root, path);
    if (typeof rawBase64 !== "string" || rawBase64.length === 0 || rawBase64.length > 24_000 || !/^[A-Za-z0-9+/=]+$/.test(rawBase64)) throw new Error("El snapshot ACL no es válido");
    await this.execute(server, credentials, `sudo -n ${LINUX_FS_HELPER} acl-restore ${shellQuote(safe.root)} ${shellQuote(safe.path)} ${shellQuote(rawBase64)}`, { timeoutMs: 30_000 });
    return this.getLinuxFileAclState(server, credentials, safe.root, safe.path);
  }

  async removeLinuxFileAcl(server: ServerRecord, credentials: ServerCredentials, root: string, path: string, entries: Array<{ type: "user" | "group"; name: string }>): Promise<LinuxFileAclState> {
    const safe = this.validateLinuxFsRootPath(root, path);
    if (!Array.isArray(entries) || entries.length < 1 || entries.length > 20) throw new Error("La lista de ACL no es válida");
    const specs = entries.map((entry) => {
      if ((entry.type !== "user" && entry.type !== "group") || !/^[a-z_][a-z0-9_.-]{0,63}$/.test(entry.name)) throw new Error("La entrada ACL no es válida");
      return `${entry.type === "user" ? "u" : "g"}:${entry.name}`;
    }).join(";");
    await this.execute(server, credentials, `sudo -n ${LINUX_FS_HELPER} acl-remove ${shellQuote(safe.root)} ${shellQuote(safe.path)} ${shellQuote(specs)}`, { timeoutMs: 30_000 });
    return this.getLinuxFileAclState(server, credentials, safe.root, safe.path);
  }

  async getLinuxQuotaInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxQuotaInventory> {
    return parseLinuxQuotaInventory(await this.execute(server, credentials, LINUX_QUOTA_INVENTORY_COMMAND));
  }

  private validateLinuxQuotaInput(targetType: "user" | "group", name: string, filesystem: string): { targetType: "user" | "group"; name: string; filesystem: string } {
    if (targetType !== "user" && targetType !== "group") throw new Error("El tipo de cuota no es válido");
    if (!/^[a-z_][a-z0-9_.-]{0,63}$/.test(name)) throw new Error("La cuenta de cuota no es válida");
    if (typeof filesystem !== "string" || !/^\/[A-Za-z0-9_./@+-]{0,255}$/.test(filesystem) || filesystem.includes("..")) throw new Error("El filesystem de cuota no es válido");
    return { targetType, name, filesystem };
  }

  async getLinuxQuotaState(server: ServerRecord, credentials: ServerCredentials, targetType: "user" | "group", name: string, filesystem: string): Promise<LinuxQuotaState> {
    const safe = this.validateLinuxQuotaInput(targetType, name, filesystem);
    const raw = await this.execute(server, credentials, `sudo -n ${LINUX_FS_HELPER} quota-state ${safe.targetType} ${safe.name} ${shellQuote(safe.filesystem)} 2>/dev/null || true`);
    return parseLinuxQuotaState(raw, safe.targetType, safe.name, safe.filesystem);
  }

  async setLinuxQuota(server: ServerRecord, credentials: ServerCredentials, targetType: "user" | "group", name: string, filesystem: string, softKb: number, hardKb: number): Promise<LinuxQuotaState> {
    const safe = this.validateLinuxQuotaInput(targetType, name, filesystem);
    if (!Number.isInteger(softKb) || !Number.isInteger(hardKb) || softKb < 0 || hardKb < 0 || softKb > 1_099_511_627_776 || hardKb > 1_099_511_627_776 || (hardKb > 0 && softKb > hardKb)) {
      throw new Error("Los límites de cuota no son válidos");
    }
    await this.execute(server, credentials, `sudo -n ${LINUX_FS_HELPER} quota-set ${safe.targetType} ${safe.name} ${shellQuote(safe.filesystem)} ${softKb} ${hardKb}`, { timeoutMs: 30_000 });
    return this.getLinuxQuotaState(server, credentials, safe.targetType, safe.name, safe.filesystem);
  }

  async getLinuxSharesInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSharesInventory> {
    const inventory = parseLinuxSharesInventory(await this.execute(server, credentials, LINUX_SHARES_INVENTORY_COMMAND));
    if (inventory.samba.available) {
      try {
        inventory.samba.shares = await this.listShares(server, credentials);
      } catch {
        inventory.samba.shares = [];
      }
    }
    return inventory;
  }

  async getLinuxNfsExportState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxNfsExportState> {
    const safeName = this.validateLinuxFsName(name, "export NFS");
    const raw = await this.execute(server, credentials, `sudo -n ${LINUX_FS_HELPER} nfs-state ${safeName} 2>/dev/null || true`);
    return parseLinuxNfsExportState(raw, safeName);
  }

  async setLinuxNfsExport(server: ServerRecord, credentials: ServerCredentials, name: string, content: string | null): Promise<LinuxNfsExportState> {
    const safeName = this.validateLinuxFsName(name, "export NFS");
    if (content === null) {
      await this.execute(server, credentials, `sudo -n ${LINUX_FS_HELPER} nfs-remove ${safeName}`, { timeoutMs: 30_000 });
    } else {
      if (typeof content !== "string" || content.length > 2000 || /[\r\n\u0000]/.test(content)) throw new Error("La definición del export NFS no es válida");
      const encoded = Buffer.from(content, "utf8").toString("base64");
      await this.execute(server, credentials, `sudo -n ${LINUX_FS_HELPER} nfs-set ${safeName} ${shellQuote(encoded)}`, { timeoutMs: 30_000 });
    }
    return this.getLinuxNfsExportState(server, credentials, safeName);
  }

  async getLinuxSambaShareState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxSambaShareState> {
    const safeName = this.validateLinuxFsName(name, "recurso Samba");
    const raw = await this.execute(server, credentials, `sudo -n ${LINUX_FS_HELPER} samba-state ${safeName} 2>/dev/null || true`);
    return parseLinuxSambaShareState(raw, safeName);
  }

  async setLinuxSambaShare(server: ServerRecord, credentials: ServerCredentials, name: string, root: string, path: string, readOnly: boolean, present: boolean): Promise<LinuxSambaShareState> {
    const safeName = this.validateLinuxFsName(name, "recurso Samba");
    if (typeof present !== "boolean" || typeof readOnly !== "boolean") throw new Error("El estado del recurso Samba no es válido");
    if (present) {
      const safe = this.validateLinuxFsRootPath(root, path);
      await this.execute(server, credentials, `sudo -n ${LINUX_FS_HELPER} samba-set ${safeName} ${shellQuote(safe.root)} ${shellQuote(safe.path)} ${readOnly ? "1" : "0"}`, { timeoutMs: 30_000 });
    } else {
      await this.execute(server, credentials, `sudo -n ${LINUX_FS_HELPER} samba-remove ${safeName}`, { timeoutMs: 30_000 });
    }
    return this.getLinuxSambaShareState(server, credentials, safeName);
  }

  private validateStorageName(value: string, label: string): string {
    if (typeof value !== "string" || !/^[A-Za-z0-9_.+-]{1,127}$/.test(value)) throw new Error(`El nombre de ${label} no es válido`);
    return value;
  }

  private validateStoragePath(value: string, label: string): string {
    if (typeof value !== "string" || !/^\/[A-Za-z0-9_./@+-]{0,255}$/.test(value) || value.includes("..") || value.split("/").some((segment) => segment === "." || segment === "..")) throw new Error(`${label} no es válido`);
    return value;
  }

  private validateStorageDevice(value: string): string {
    if (typeof value !== "string" || !/^\/dev\/[A-Za-z0-9/_.-]{1,200}$/.test(value) || value.includes("..")) throw new Error("El dispositivo no es válido");
    return value;
  }

  async getLinuxStorageInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxStorageInventory> {
    return parseLinuxStorageInventory(await this.execute(server, credentials, LINUX_STORAGE_INVENTORY_COMMAND));
  }

  async getLinuxLvmLvState(server: ServerRecord, credentials: ServerCredentials, vg: string, lv: string): Promise<LinuxLvmLvState> {
    const safeVg = this.validateStorageName(vg, "VG"); const safeLv = this.validateStorageName(lv, "LV");
    return parseLinuxLvmState(await this.execute(server, credentials, `sudo -n ${LINUX_STORAGE_HELPER} lvm-lv-state ${safeVg} ${safeLv} 2>/dev/null || true`));
  }

  async createLinuxLvmLv(server: ServerRecord, credentials: ServerCredentials, vg: string, lv: string, sizeMb: number): Promise<LinuxLvmLvState> {
    const safeVg = this.validateStorageName(vg, "VG"); const safeLv = this.validateStorageName(lv, "LV");
    if (!Number.isInteger(sizeMb) || sizeMb < 1 || sizeMb > 1_048_576) throw new Error("El tamaño del LV no es válido");
    await this.execute(server, credentials, `sudo -n ${LINUX_STORAGE_HELPER} lvm-lv-create ${safeVg} ${safeLv} ${sizeMb}`, { timeoutMs: 60_000 });
    return this.getLinuxLvmLvState(server, credentials, safeVg, safeLv);
  }

  async removeLinuxLvmLv(server: ServerRecord, credentials: ServerCredentials, vg: string, lv: string): Promise<LinuxLvmLvState> {
    const safeVg = this.validateStorageName(vg, "VG"); const safeLv = this.validateStorageName(lv, "LV");
    await this.execute(server, credentials, `sudo -n ${LINUX_STORAGE_HELPER} lvm-lv-remove ${safeVg} ${safeLv}`, { timeoutMs: 60_000 });
    return this.getLinuxLvmLvState(server, credentials, safeVg, safeLv);
  }

  async getLinuxLvmSnapshotState(server: ServerRecord, credentials: ServerCredentials, vg: string, snapshot: string): Promise<LinuxLvmLvState> {
    const safeVg = this.validateStorageName(vg, "VG"); const safeSnap = this.validateStorageName(snapshot, "snapshot");
    return parseLinuxLvmState(await this.execute(server, credentials, `sudo -n ${LINUX_STORAGE_HELPER} lvm-snapshot-state ${safeVg} ${safeSnap} 2>/dev/null || true`));
  }

  async createLinuxLvmSnapshot(server: ServerRecord, credentials: ServerCredentials, vg: string, lv: string, snapshot: string, sizeMb: number): Promise<LinuxLvmLvState> {
    const safeVg = this.validateStorageName(vg, "VG"); const safeLv = this.validateStorageName(lv, "LV"); const safeSnap = this.validateStorageName(snapshot, "snapshot");
    if (!Number.isInteger(sizeMb) || sizeMb < 1 || sizeMb > 1_048_576) throw new Error("El tamaño del snapshot no es válido");
    await this.execute(server, credentials, `sudo -n ${LINUX_STORAGE_HELPER} lvm-snapshot-create ${safeVg} ${safeLv} ${safeSnap} ${sizeMb}`, { timeoutMs: 60_000 });
    return this.getLinuxLvmSnapshotState(server, credentials, safeVg, safeSnap);
  }

  async removeLinuxLvmSnapshot(server: ServerRecord, credentials: ServerCredentials, vg: string, snapshot: string): Promise<LinuxLvmLvState> {
    const safeVg = this.validateStorageName(vg, "VG"); const safeSnap = this.validateStorageName(snapshot, "snapshot");
    await this.execute(server, credentials, `sudo -n ${LINUX_STORAGE_HELPER} lvm-snapshot-remove ${safeVg} ${safeSnap}`, { timeoutMs: 60_000 });
    return this.getLinuxLvmSnapshotState(server, credentials, safeVg, safeSnap);
  }

  async getLinuxFstabState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxFstabState> {
    const safeName = this.validateLinuxFsName(name, "entrada fstab");
    return parseLinuxFstabState(await this.execute(server, credentials, `sudo -n ${LINUX_STORAGE_HELPER} fstab-state ${safeName} 2>/dev/null || true`));
  }

  async setLinuxFstab(server: ServerRecord, credentials: ServerCredentials, name: string, input: { device: string; mountpoint: string; fstype: string; options: string } | null): Promise<LinuxFstabState> {
    const safeName = this.validateLinuxFsName(name, "entrada fstab");
    if (input === null) {
      await this.execute(server, credentials, `sudo -n ${LINUX_STORAGE_HELPER} fstab-remove ${safeName}`, { timeoutMs: 60_000 });
    } else {
      const device = this.validateStorageDevice(input.device);
      const mountpoint = this.validateStoragePath(input.mountpoint, "El punto de montaje");
      if (input.fstype !== "ext4" && input.fstype !== "xfs") throw new Error("El tipo de filesystem no está permitido");
      if (!/^(?:defaults|noatime|nodiratime|relatime|ro|rw|nosuid|nodev|noexec|noauto|x-systemd\.automount)(?:,(?:defaults|noatime|nodiratime|relatime|ro|rw|nosuid|nodev|noexec|noauto|x-systemd\.automount))*$/.test(input.options)) throw new Error("Las opciones de montaje no están permitidas");
      await this.execute(server, credentials, `sudo -n ${LINUX_STORAGE_HELPER} fstab-set ${safeName} ${shellQuote(device)} ${shellQuote(mountpoint)} ${input.fstype} ${shellQuote(input.options)}`, { timeoutMs: 60_000 });
    }
    return this.getLinuxFstabState(server, credentials, safeName);
  }

  async getLinuxMkfsState(server: ServerRecord, credentials: ServerCredentials, device: string): Promise<LinuxMkfsState> {
    const safeDevice = this.validateStorageDevice(device);
    return parseLinuxMkfsState(await this.execute(server, credentials, `sudo -n ${LINUX_STORAGE_HELPER} mkfs-state ${shellQuote(safeDevice)} 2>/dev/null || true`));
  }

  async runLinuxMkfs(server: ServerRecord, credentials: ServerCredentials, device: string, fstype: string, label: string | null): Promise<LinuxMkfsState> {
    const safeDevice = this.validateStorageDevice(device);
    if (fstype !== "ext4" && fstype !== "xfs") throw new Error("El tipo de filesystem no está permitido");
    if (label !== null && !/^[A-Za-z0-9_-]{1,16}$/.test(label)) throw new Error("La etiqueta no es válida");
    const labelArg = label ? ` ${label}` : "";
    await this.execute(server, credentials, `sudo -n ${LINUX_STORAGE_HELPER} mkfs-run ${shellQuote(safeDevice)} ${fstype}${labelArg}`, { timeoutMs: 120_000 });
    return this.getLinuxMkfsState(server, credentials, safeDevice);
  }

  async getLinuxFsState(server: ServerRecord, credentials: ServerCredentials, mountpoint: string): Promise<LinuxFsState> {
    const safeMp = this.validateStoragePath(mountpoint, "El punto de montaje");
    return parseLinuxFsState(await this.execute(server, credentials, `sudo -n ${LINUX_STORAGE_HELPER} fs-state ${shellQuote(safeMp)} 2>/dev/null || true`));
  }

  async expandLinuxFilesystem(server: ServerRecord, credentials: ServerCredentials, mountpoint: string): Promise<LinuxFsState> {
    const safeMp = this.validateStoragePath(mountpoint, "El punto de montaje");
    await this.execute(server, credentials, `sudo -n ${LINUX_STORAGE_HELPER} fs-expand ${shellQuote(safeMp)}`, { timeoutMs: 120_000 });
    return this.getLinuxFsState(server, credentials, safeMp);
  }

  async getLinuxNetworkInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxNetworkInventory> {
    return parseLinuxNetworkInventory(await this.execute(server, credentials, LINUX_NETWORK_INVENTORY_COMMAND));
  }

  private validateLinuxTopology(kind: string, name: string): void {
    if (kind !== "vlan" && kind !== "bridge" && kind !== "bond") throw new Error("El tipo de topología de red no es válido");
    if (typeof name !== "string" || !/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/.test(name) || name.includes("..")) {
      throw new Error("El nombre de interfaz no es válido");
    }
  }

  async getLinuxNetworkTopologyState(server: ServerRecord, credentials: ServerCredentials, kind: "vlan" | "bridge" | "bond", name: string): Promise<LinuxNetworkTopologyState> {
    this.validateLinuxTopology(kind, name);
    return parseLinuxNetworkTopologyState(
      await this.execute(server, credentials, `sudo -n ${LINUX_NETWORK_HELPER} topology-state ${kind} ${name} 2>/dev/null || true`),
    );
  }

  async setLinuxNetworkTopology(server: ServerRecord, credentials: ServerCredentials, input: { kind: "vlan" | "bridge" | "bond"; name: string; enabled: boolean; parent?: string; vlanId?: number }): Promise<LinuxNetworkTopologyState> {
    this.validateLinuxTopology(input.kind, input.name);
    if (typeof input.enabled !== "boolean") throw new Error("El estado de la topología de red no es válido");
    let parent = "-";
    let vlanId = "-";
    if (input.kind === "vlan") {
      if (typeof input.parent !== "string") throw new Error("La interfaz padre de la VLAN no es válida");
      this.validateLinuxTopology("bridge", input.parent);
      if (typeof input.vlanId !== "number" || !Number.isInteger(input.vlanId) || input.vlanId < 1 || input.vlanId > 4094) throw new Error("El VLAN id no es válido");
      parent = input.parent;
      vlanId = String(input.vlanId);
    }
    await this.execute(
      server,
      credentials,
      `sudo -n ${LINUX_NETWORK_HELPER} topology-set ${input.kind} ${input.name} ${input.enabled ? "1" : "0"} ${parent} ${vlanId}`,
      { timeoutMs: 60_000 },
    );
    return this.getLinuxNetworkTopologyState(server, credentials, input.kind, input.name);
  }

  private validateNetplanName(name: string): string {
    if (typeof name !== "string" || !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(name)) throw new Error("El nombre de configuración netplan no es válido");
    return name;
  }

  async getLinuxNetplanState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxNetplanState> {
    const safeName = this.validateNetplanName(name);
    return parseLinuxNetplanState(await this.execute(server, credentials, `sudo -n ${LINUX_NETWORK_HELPER} netplan-state ${safeName} 2>/dev/null || true`));
  }

  async applyLinuxNetplan(server: ServerRecord, credentials: ServerCredentials, name: string, yaml: string, delaySeconds: number): Promise<LinuxNetplanState> {
    const safeName = this.validateNetplanName(name);
    if (typeof yaml !== "string" || yaml.length === 0 || yaml.length > 4000 || /[\r\u0000]/.test(yaml)) throw new Error("El YAML de netplan no es válido");
    if (!Number.isInteger(delaySeconds) || delaySeconds < 30 || delaySeconds > 900) throw new Error("La ventana de confirmación debe estar entre 30 y 900 segundos");
    const encoded = Buffer.from(yaml, "utf8").toString("base64");
    await this.execute(server, credentials, `sudo -n ${LINUX_NETWORK_HELPER} netplan-set ${safeName} ${shellQuote(encoded)} ${delaySeconds}`, { timeoutMs: 60_000 });
    return this.getLinuxNetplanState(server, credentials, safeName);
  }

  async confirmLinuxNetplan(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxNetplanState> {
    const safeName = this.validateNetplanName(name);
    await this.execute(server, credentials, `sudo -n ${LINUX_NETWORK_HELPER} netplan-confirm ${safeName}`, { timeoutMs: 30_000 });
    return this.getLinuxNetplanState(server, credentials, safeName);
  }

  async getLinuxNetworkDnsState(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxNetworkDnsState> {
    return parseLinuxNetworkDnsState(await this.execute(server, credentials, `sudo -n ${LINUX_NETWORK_HELPER} dns-state 2>/dev/null || true`));
  }

  async setLinuxNetworkDns(server: ServerRecord, credentials: ServerCredentials, content: string | null): Promise<LinuxNetworkDnsState> {
    if (content === null) {
      await this.execute(server, credentials, `sudo -n ${LINUX_NETWORK_HELPER} dns-clear`, { timeoutMs: 30_000 });
    } else {
      if (content.length === 0 || content.length > 2000 || /\u0000/.test(content)) throw new Error("La configuración DNS no es válida");
      const encoded = Buffer.from(content, "utf8").toString("base64");
      await this.execute(server, credentials, `sudo -n ${LINUX_NETWORK_HELPER} dns-set ${shellQuote(encoded)}`, { timeoutMs: 30_000 });
    }
    return this.getLinuxNetworkDnsState(server, credentials);
  }

  private validateLinuxRouteDestination(value: string): string {
    const match = /^(\d{1,3}\.){3}\d{1,3}\/(\d{1,2})$/.exec(value);
    if (!match) throw new Error("El destino debe ser un CIDR IPv4 válido");
    const prefix = Number(match[2]);
    if (!Number.isInteger(prefix) || prefix < 8 || prefix > 32) throw new Error("El prefijo del destino debe estar entre /8 y /32 (no se permite ruta por defecto)");
    return value;
  }

  private validateLinuxRouteGateway(value: string): string {
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(value)) throw new Error("El gateway debe ser una IPv4 válida");
    return value;
  }

  async getLinuxNetworkRouteState(server: ServerRecord, credentials: ServerCredentials, destination: string): Promise<LinuxNetworkRouteState> {
    const safeDest = this.validateLinuxRouteDestination(destination);
    return parseLinuxNetworkRouteState(await this.execute(server, credentials, `sudo -n ${LINUX_NETWORK_HELPER} route-state ${safeDest} 2>/dev/null || true`));
  }

  async setLinuxNetworkRoute(server: ServerRecord, credentials: ServerCredentials, destination: string, gateway: string, device: string | null): Promise<LinuxNetworkRouteState> {
    const safeDest = this.validateLinuxRouteDestination(destination);
    const safeGw = this.validateLinuxRouteGateway(gateway);
    const safeDev = device === null ? "-" : device;
    if (!/^(?:-|[A-Za-z0-9_.:-]{1,15})$/.test(safeDev)) throw new Error("La interfaz no es válida");
    await this.execute(server, credentials, `sudo -n ${LINUX_NETWORK_HELPER} route-set ${safeDest} ${safeGw} ${safeDev}`, { timeoutMs: 30_000 });
    return this.getLinuxNetworkRouteState(server, credentials, safeDest);
  }

  async removeLinuxNetworkRoute(server: ServerRecord, credentials: ServerCredentials, destination: string): Promise<LinuxNetworkRouteState> {
    const safeDest = this.validateLinuxRouteDestination(destination);
    await this.execute(server, credentials, `sudo -n ${LINUX_NETWORK_HELPER} route-remove ${safeDest}`, { timeoutMs: 30_000 });
    return this.getLinuxNetworkRouteState(server, credentials, safeDest);
  }

  async restoreLinuxNetworkRoute(server: ServerRecord, credentials: ServerCredentials, destination: string, content: string): Promise<LinuxNetworkRouteState> {
    const safeDest = this.validateLinuxRouteDestination(destination);
    if (typeof content !== "string" || content.length === 0 || content.length > 500 || /[\r\n\u0000]/.test(content)) throw new Error("La ruta snapshot no es válida");
    const encoded = Buffer.from(content, "utf8").toString("base64");
    await this.execute(server, credentials, `sudo -n ${LINUX_NETWORK_HELPER} route-restore ${safeDest} ${shellQuote(encoded)}`, { timeoutMs: 30_000 });
    return this.getLinuxNetworkRouteState(server, credentials, safeDest);
  }

  async getLinuxWebInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxWebInventory> {
    const services: LinuxWebServiceState[] = [];
    for (const service of ["nginx", "apache2", "httpd", "haproxy", "caddy"] as const) {
      services.push(await this.getLinuxWebServiceState(server, credentials, service));
    }
    const parseNames = (raw: string, stripConf: boolean) => new Set(raw.split(/\r?\n/).map((item) => item.trim())
      .map((item) => stripConf && item.endsWith(".conf") ? item.slice(0, -5) : item)
      .filter((item) => /^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$/.test(item) && !item.includes("..")));
    const nginxAvailable = parseNames(await this.execute(server, credentials, "ls -1 /etc/nginx/sites-available 2>/dev/null | head -n 200 || true"), false);
    const nginxEnabled = parseNames(await this.execute(server, credentials, "ls -1 /etc/nginx/sites-enabled 2>/dev/null | head -n 200 || true"), false);
    const apacheAvailable = parseNames(await this.execute(server, credentials, "ls -1 /etc/apache2/sites-available 2>/dev/null | head -n 200 || true"), true);
    const apacheEnabled = parseNames(await this.execute(server, credentials, "ls -1 /etc/apache2/sites-enabled 2>/dev/null | head -n 200 || true"), true);
    const httpdAvailable = parseNames(await this.execute(server, credentials, "ls -1 /etc/httpd/conf.d-available 2>/dev/null | head -n 200 || true"), true);
    const httpdEnabled = parseNames(await this.execute(server, credentials, "ls -1 /etc/httpd/conf.d 2>/dev/null | head -n 200 || true"), true);
    const sites: LinuxWebInventory["sites"] = [];
    for (const siteName of new Set([...nginxAvailable, ...nginxEnabled])) {
      sites.push({ webServer: "nginx", siteName, available: nginxAvailable.has(siteName), enabled: nginxEnabled.has(siteName) });
    }
    for (const siteName of new Set([...apacheAvailable, ...apacheEnabled])) {
      sites.push({ webServer: "apache2", siteName, available: apacheAvailable.has(siteName), enabled: apacheEnabled.has(siteName) });
    }
    for (const siteName of new Set([...httpdAvailable, ...httpdEnabled])) {
      sites.push({ webServer: "httpd", siteName, available: httpdAvailable.has(siteName), enabled: httpdEnabled.has(siteName) });
    }
    return { supported: true, services, sites: sites.slice(0, 400) };
  }

  async systemInfo(server: ServerRecord, credentials: ServerCredentials): Promise<SystemInfo> {
    return parseSystemInfo(await this.execute(server, credentials, diagnosticCommands.systemInfo));
  }

  async listeningPorts(server: ServerRecord, credentials: ServerCredentials): Promise<ListeningPort[]> {
    return parseListeningPorts(await this.execute(server, credentials, diagnosticCommands.listeningPorts));
  }

  async processByPort(server: ServerRecord, credentials: ServerCredentials, port: number): Promise<PortProcessInfo | null> {
    const validPort = validatePort(port);
    const ports = parseListeningPorts(await this.execute(server, credentials, `ss -tlnpH "sport = :${validPort}" | head -n 20`));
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
    const detail = parseProcessDetail(await this.execute(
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
    const raw = await this.execute(
      server,
      credentials,
      `ps -eo user=,pid=,pcpu=,pmem=,rss=,comm=,args= --sort=${sortFlag} | head -n 200`,
    );
    return applyProcessQuery(parseProcessList(raw), query);
  }

  async diskUsage(server: ServerRecord, credentials: ServerCredentials): Promise<DiskUsageEntry[]> {
    return parseDiskUsage(await this.execute(server, credentials, diagnosticCommands.diskUsage));
  }

  async tailLog(server: ServerRecord, credentials: ServerCredentials, query: LogTailQuery): Promise<LogTail> {
    const logQuery = normalizeLogQuery(query);
    if (logQuery.kind === "unit") {
      const flags = [`-u`, logQuery.value, `-n`, String(logQuery.lines), `--no-pager`, `-o`, `short-iso`];
      const priority = journalPriority(logQuery.level);
      if (priority) flags.push("-p", priority);
      if (logQuery.since) flags.push("--since", shellQuote(logQuery.since));
      const raw = await this.execute(server, credentials, `journalctl ${flags.join(" ")}`);
      return parseLogTail(raw, `unit:${logQuery.value}`, logQuery.lines);
    }
    if (logQuery.kind === "file") {
      const raw = await this.execute(server, credentials, `tail -n ${logQuery.lines} -- ${shellQuote(logQuery.value)}`);
      return parseLogTail(raw, `file:${logQuery.value}`, logQuery.lines);
    }
    throw new Error("El conector SSH no admite registros de eventos de Windows");
  }

  async searchLogs(server: ServerRecord, credentials: ServerCredentials, query: LogSearchQuery): Promise<LogSearchResult> {
    const parsed = normalizeSearchQuery(query);
    if (parsed.kind === "eventlog") throw new Error("El conector SSH no admite registros de eventos de Windows");
    const pattern = shellQuote(validateSearchPattern(parsed.pattern));
    if (parsed.kind === "file") {
      const raw = await this.execute(server, credentials, `tail -n ${parsed.lines} -- ${shellQuote(parsed.value)} | grep -n -i -m ${parsed.maxMatches} -F -e ${pattern} || true`);
      return parseLogSearch(raw, `file:${parsed.value}`, parsed.pattern, parsed.maxMatches);
    }
    const flags = [`-u`, parsed.value, `-n`, String(parsed.lines), `--no-pager`, `-o`, `short-iso`];
    const priority = journalPriority(parsed.level);
    if (priority) flags.push("-p", priority);
    if (parsed.since) flags.push("--since", shellQuote(parsed.since));
    const raw = await this.execute(server, credentials, `journalctl ${flags.join(" ")} | grep -n -i -m ${parsed.maxMatches} -F -e ${pattern} || true`);
    return parseLogSearch(raw, `unit:${parsed.value}`, parsed.pattern, parsed.maxMatches);
  }

  async logSources(server: ServerRecord, credentials: ServerCredentials): Promise<LogSources> {
    const files = allowedLogFiles.map((file) => shellQuote(file)).join(" ");
    const raw = await this.execute(server, credentials, `printf '%s\\n' '--INFRAOPS-FILES--'; for f in ${files}; do [ -f "$f" ] && printf '%s\\n' "$f"; done; printf '%s\\n' '--INFRAOPS-UNITS--'; systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | awk '{print $1}' | head -n 100`);
    return parseLogSources(raw);
  }

  systemUsers(server: ServerRecord, credentials: ServerCredentials): Promise<SystemAccounts> {
    return this.execute(server, credentials, diagnosticCommands.systemUsers).then(parseSystemAccounts);
  }

  networkInfo(server: ServerRecord, credentials: ServerCredentials): Promise<NetworkInfo> {
    return this.execute(server, credentials, diagnosticCommands.networkInfo).then(parseNetworkInfo);
  }

  async networkProbe(server: ServerRecord, credentials: ServerCredentials, request: { mode: "ping" | "dns" | "tcp" | "traceroute"; target: string; port?: number }): Promise<NetworkProbeResult> {
    const query = validateNetworkProbe(request);
    if (query.mode === "ping") {
      const raw = await this.execute(server, credentials, `ping -c 3 -W 2 ${shellQuote(query.target)} >/dev/null 2>&1; echo $?`);
      const success = raw.trim() === "0";
      return { mode: "ping", target: query.target, port: null, success, addresses: [], summary: success ? "Responde a ping" : "Sin respuesta a ping" };
    }
    if (query.mode === "dns") {
      const raw = await this.execute(server, credentials, `getent ahosts ${shellQuote(query.target)} 2>/dev/null | awk '{print $1}' | sort -u | head -n 20`);
      const addresses = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean).slice(0, 20);
      const success = addresses.length > 0;
      return { mode: "dns", target: query.target, port: null, success, addresses, summary: success ? "Resolución DNS correcta" : "Sin registros DNS" };
    }
    if (query.mode === "traceroute") {
      const raw = await this.execute(
        server,
        credentials,
        `if command -v traceroute >/dev/null 2>&1; then traceroute -n -m 15 -w 2 -q 1 ${shellQuote(query.target)} 2>&1 || true; elif command -v tracepath >/dev/null 2>&1; then tracepath -n -m 15 ${shellQuote(query.target)} 2>&1 || true; else echo 'Sin traceroute'; fi`,
      );
      const hops = raw.split(/\r?\n/).map((line) => line.trim()).filter((line) => /^\d+:?\s+/.test(line)).slice(0, 20).map((line) => line.slice(0, 200));
      const success = hops.length > 0;
      return {
        mode: "traceroute",
        target: query.target,
        port: null,
        success,
        addresses: [],
        hops,
        summary: success ? `Trayecto con ${hops.length} saltos` : "Sin trayecto de red",
      };
    }
    const port = query.port as number;
    const raw = await this.execute(server, credentials, `timeout 3 bash -c ${shellQuote(`exec 3<>/dev/tcp/${query.target}/${port}`)} >/dev/null 2>&1; echo $?`);
    const success = raw.trim() === "0";
    return {
      mode: "tcp",
      target: query.target,
      port,
      success,
      addresses: [],
      summary: success ? `Puerto ${port} accesible` : `Puerto ${port} no accesible`,
    };
  }

  listDirectory(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest & { limit: number }): Promise<RemoteDirectoryListing> {
    return runSftp(server, credentials, async (sftp) => {
      const path = assertSafePathArgument(request.path);
      const stats = await secureSftpEntry(sftp, request.root, path);
      if (!stats.isDirectory()) throw new Error("La ruta remota no es un directorio");
      const entries = await callbackValue<FileEntryWithStats[]>((callback) => sftp.readdir(path, callback));
      const selected: RemoteDirectoryEntry[] = entries
        .filter((entry) => entry.filename !== "." && entry.filename !== "..")
        .slice(0, request.limit + 1)
        .map((entry) => {
          const isSymlink = entry.attrs.isSymbolicLink();
          const type: RemoteDirectoryEntry["type"] = isSymlink ? "symlink" : entry.attrs.isDirectory() ? "directory" : entry.attrs.isFile() ? "file" : "other";
          return {
            name: entry.filename,
            type,
            size: type === "directory" ? null : entry.attrs.size,
            modifiedAt: new Date(entry.attrs.mtime * 1000).toISOString(),
          };
        })
        .sort((left, right) => (left.type === right.type ? left.name.localeCompare(right.name) : left.type === "directory" ? -1 : 1));
      return { path, entries: selected.slice(0, request.limit), truncated: selected.length > request.limit };
    });
  }

  readTextFile(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest & { maxBytes: number }): Promise<RemoteTextFile> {
    return runSftp(server, credentials, async (sftp) => {
      const path = assertSafePathArgument(request.path);
      const stats = await secureSftpEntry(sftp, request.root, path);
      if (!stats.isFile()) throw new Error("La ruta remota no es un archivo regular");
      const maxBytes = Math.min(Math.max(1, request.maxBytes), MAX_TEXT_BYTES);
      const length = Math.min(stats.size, maxBytes);
      let content = "";
      if (length > 0) {
        const handle = await callbackValue<Buffer>((callback) => sftp.open(path, "r", callback));
        try {
          const buffer = Buffer.alloc(length);
          const bytesRead = await new Promise<number>((resolve, reject) => {
            sftp.read(handle, buffer, 0, length, 0, (error, bytes) => error ? reject(error) : resolve(bytes));
          });
          content = new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, bytesRead));
        } finally {
          await callbackDone((callback) => sftp.close(handle, callback)).catch(() => undefined);
        }
      }
      return { path, size: stats.size, content, truncated: stats.size > maxBytes };
    });
  }

  searchFiles(server: ServerRecord, credentials: ServerCredentials, request: RemoteFileSearchRequest): Promise<RemoteFileSearchResult> {
    return runSftp(server, credentials, async (sftp) => {
      const root = assertSafePathArgument(request.root);
      const searchPath = assertSafePathArgument(request.path);
      if (!isWithinRoot(root, searchPath)) throw new Error("La ruta remota sale de la raíz permitida");
      const pattern = validateSearchPattern(request.pattern);
      const realRoot = await sftpRealpath(sftp, root);
      if (realRoot !== root) throw new Error("La raíz remota permitida no es un directorio seguro");
      const rootStats = await sftpStat(sftp, root);
      if (!rootStats.isDirectory() || rootStats.isSymbolicLink()) throw new Error("La raíz remota no es un directorio seguro");
      const realSearch = await sftpRealpath(sftp, searchPath);
      if (realSearch !== searchPath || !isWithinRoot(root, realSearch)) throw new Error("La ruta remota sale de la raiz permitida");
      const searchStats = await sftpStat(sftp, searchPath);
      if (!searchStats.isDirectory() || searchStats.isSymbolicLink()) throw new Error("La ruta remota no es un directorio seguro");
      const matches: RemoteFileSearchResult["matches"] = [];
      let scanned = 0;
      let truncated = false;
      async function walk(directory: string, depth: number): Promise<void> {
        if (scanned >= MAX_FILE_SEARCH_SCANNED || matches.length >= request.maxResults) {
          truncated = true;
          return;
        }
        let entries: FileEntryWithStats[];
        try {
          entries = await callbackValue<FileEntryWithStats[]>((callback) => sftp.readdir(directory, callback));
        } catch {
          return;
        }
        for (const entry of entries) {
          if (entry.filename === "." || entry.filename === "..") continue;
          if (scanned >= MAX_FILE_SEARCH_SCANNED) { truncated = true; return; }
          scanned += 1;
          const path = remoteJoin(directory, entry.filename);
          const isSymlink = entry.attrs.isSymbolicLink();
          const type = isSymlink ? "symlink" : entry.attrs.isDirectory() ? "directory" : entry.attrs.isFile() ? "file" : "other";
          if (matchesFilePattern(entry.filename, pattern)) {
            if (matches.length >= request.maxResults) { truncated = true; return; }
            matches.push({
              path,
              name: entry.filename,
              type,
              size: type === "directory" ? null : entry.attrs.size,
              modifiedAt: new Date(entry.attrs.mtime * 1000).toISOString(),
            });
          }
          if (entry.attrs.isDirectory() && !isSymlink && depth < 3) await walk(path, depth + 1);
        }
      }
      await walk(searchPath, 0);
      return {
        root: searchPath,
        pattern,
        matches: matches.slice(0, Math.min(request.maxResults, MAX_FILE_SEARCH_RESULTS)),
        scanned,
        truncated: truncated || matches.length > request.maxResults,
      };
    });
  }

  async folderUsage(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest): Promise<FolderUsage> {
    const path = assertSafePathArgument(request.path);
    if (!isWithinRoot(assertSafePathArgument(request.root), path)) throw new Error("La ruta remota sale de la raíz permitida");
    const raw = await this.execute(server, credentials, `du -sk -- ${shellQuote(path)} | head -n 1`);
    return parseFolderUsage(raw, path);
  }

  async getPermissions(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest): Promise<FilePermissionInfo> {
    const path = assertSafePathArgument(request.path);
    if (!isWithinRoot(assertSafePathArgument(request.root), path)) throw new Error("La ruta remota sale de la raíz permitida");
    const raw = await this.execute(server, credentials, `stat -c '%U %G %a' -- ${shellQuote(path)}; printf '\\n--INFRAOPS-ACL--\\n'; getfacl -p -- ${shellQuote(path)} 2>/dev/null | head -n 50`);
    return parsePermissions(raw, path);
  }

  async listShares(server: ServerRecord, credentials: ServerCredentials): Promise<SharedFolderInfo[]> {
    return parseShares(await this.execute(server, credentials, "testparm -s 2>/dev/null || true"));
  }

  async createFolder(server: ServerRecord, credentials: ServerCredentials, request: CreateFolderRequest): Promise<FileOperationResult> {
    const root = assertSafePathArgument(request.root);
    const path = assertSafePathArgument(request.path);
    if (path === root || !isWithinRoot(root, path)) throw new Error("La ruta remota sale de la raíz permitida");
    await this.execute(server, credentials, `test -d ${shellQuote(root)} && mkdir -p -- ${shellQuote(path)}`);
    return { path, summary: "Carpeta creada" };
  }

  async writeTextFile(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { content: string; overwrite: boolean },
  ): Promise<FileOperationResult> {
    if (typeof request.content !== "string" || request.content.length > 32000 || request.content.includes("\u0000") || typeof request.overwrite !== "boolean") {
      throw new Error("Los parámetros de escritura de archivo no son válidos");
    }
    const root = assertSafePathArgument(request.root);
    const path = assertSafePathArgument(request.path);
    if (path === root || !isWithinRoot(root, path)) throw new Error("La ruta remota sale de la raíz permitida");
    const parent = path.slice(0, path.lastIndexOf("/")) || "/";
    return runSftp(server, credentials, async (sftp) => {
      const realRoot = await sftpRealpath(sftp, root);
      if (realRoot !== root) throw new Error("La raíz remota permitida no es un directorio seguro");
      const rootStats = await sftpStat(sftp, root);
      if (!rootStats.isDirectory() || rootStats.isSymbolicLink()) throw new Error("La raíz remota permitida no es un directorio seguro");
      const parentStats = await sftpStat(sftp, parent);
      if (!parentStats.isDirectory() || parentStats.isSymbolicLink()) throw new Error("La carpeta destino no es un directorio seguro");
      if (await sftpRealpath(sftp, parent) !== parent) throw new Error("La carpeta destino sale de la raíz permitida");
      try {
        const current = await secureSftpEntry(sftp, root, path);
        if (!current.isFile()) throw new Error("La ruta remota no es un archivo regular");
        if (!request.overwrite) throw new Error("El archivo ya existe");
      } catch (error) {
        if (!isMissingFile(error)) throw error;
      }
      await callbackDone((callback) => sftp.writeFile(path, Buffer.from(request.content, "utf8"), { mode: 0o644 }, callback));
      return { path, summary: "Archivo de texto escrito" };
    });
  }

  private async transferPath(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { destination: string; overwrite: boolean },
    operation: "copy" | "move",
  ): Promise<FileOperationResult> {
    if (typeof request.destination !== "string" || typeof request.overwrite !== "boolean") throw new Error("Los parámetros de transferencia de ruta no son válidos");
    const root = assertSafePathArgument(request.root);
    const source = assertSafePathArgument(request.path);
    const destination = assertSafePathArgument(request.destination);
    if (source === root || destination === root || !isWithinRoot(root, source) || !isWithinRoot(root, destination)) {
      throw new Error("La ruta remota sale de la raíz permitida");
    }
    if (source === destination) throw new Error("El origen y el destino no pueden ser iguales");
    const destinationParent = destination.slice(0, destination.lastIndexOf("/")) || "/";
    const checks = [
      `test -d ${shellQuote(root)}`,
      `test -e ${shellQuote(source)}`,
      `test ! -L ${shellQuote(source)}`,
      `test -d ${shellQuote(destinationParent)}`,
      `test ! -L ${shellQuote(destinationParent)}`,
      request.overwrite
        ? `{ test ! -e ${shellQuote(destination)} || test ! -d ${shellQuote(destination)}; }`
        : `test ! -e ${shellQuote(destination)}`,
    ];
    const command = operation === "copy" ? "cp -a" : "mv";
    await this.execute(server, credentials, `${checks.join(" && ")} && ${command} -- ${shellQuote(source)} ${shellQuote(destination)}`);
    return { path: destination, summary: operation === "copy" ? "Ruta copiada" : "Ruta movida" };
  }

  async copyPath(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { destination: string; overwrite: boolean },
  ): Promise<FileOperationResult> {
    return this.transferPath(server, credentials, request, "copy");
  }

  async movePath(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { destination: string; overwrite: boolean },
  ): Promise<FileOperationResult> {
    return this.transferPath(server, credentials, request, "move");
  }

  async deletePath(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { recursive: boolean },
  ): Promise<FileOperationResult> {
    if (typeof request.recursive !== "boolean") throw new Error("Los parámetros de eliminación de ruta no son válidos");
    const root = assertSafePathArgument(request.root);
    const path = assertSafePathArgument(request.path);
    if (path === root || !isWithinRoot(root, path)) throw new Error("La ruta remota sale de la raíz permitida");
    const flags = request.recursive ? "-rf" : "-f";
    await this.execute(
      server,
      credentials,
      `test -d ${shellQuote(root)} && test -e ${shellQuote(path)} && test ! -L ${shellQuote(path)} && rm ${flags} -- ${shellQuote(path)}`,
    );
    return { path, summary: "Ruta eliminada" };
  }

  async createSharedFolder(server: ServerRecord, credentials: ServerCredentials, request: CreateSharedFolderRequest): Promise<FileOperationResult> {
    const root = assertSafePathArgument(request.root);
    const path = assertSafePathArgument(request.path);
    if (path === root || !isWithinRoot(root, path)) throw new Error("La ruta remota sale de la raíz permitida");
    const mode = validateOptionalMode(request.mode) ?? "0750";
    const owner = validateOptionalOwner(request.owner);
    const group = validateOptionalOwner(request.group);
    const commands = [`test -d ${shellQuote(root)}`, `mkdir -p -- ${shellQuote(path)}`, `chmod ${mode} -- ${shellQuote(path)}`];
    if (owner || group) commands.push(`chown ${shellQuote(`${owner ?? ""}${group ? `:${group}` : ""}`)} -- ${shellQuote(path)}`);
    await this.execute(server, credentials, commands.join(" && "));
    return { path, summary: `Carpeta compartida preparada con modo ${mode}` };
  }

  async setPermissions(server: ServerRecord, credentials: ServerCredentials, request: SetPermissionsRequest): Promise<FileOperationResult> {
    const path = assertSafePathArgument(request.path);
    if (!isWithinRoot(assertSafePathArgument(request.root), path)) throw new Error("La ruta remota sale de la raíz permitida");
    if (request.acl?.length) throw new Error("Las ACL solo están disponibles en Windows; usa mode, owner o group");
    const mode = validateOptionalMode(request.mode);
    const owner = validateOptionalOwner(request.owner);
    const group = validateOptionalOwner(request.group);
    if (!mode && !owner && !group) throw new Error("Indica al menos mode, owner o group");
    const recursive = request.recursive === true ? "-R " : "";
    const commands = [`test -e -- ${shellQuote(path)}`];
    if (mode) commands.push(`chmod ${recursive}${mode} -- ${shellQuote(path)}`);
    if (owner || group) commands.push(`chown ${recursive}${shellQuote(`${owner ?? ""}${group ? `:${group}` : ""}`)} -- ${shellQuote(path)}`);
    assertRemotePath(request.path);
    await this.execute(server, credentials, commands.join(" && "));
    return { path, summary: "Permisos actualizados" };
  }

  async listCertificates(server: ServerRecord, credentials: ServerCredentials): Promise<CertificateInfo[]> {
    const certRoots = ["/etc/ssl", "/etc/letsencrypt", "/etc/pki/tls", "/etc/nginx"];
    const raw = await this.execute(server, credentials, "find /etc/ssl/certs /etc/ssl/infraops /etc/letsencrypt/live /etc/pki/tls/certs /etc/nginx -maxdepth 4 -type f \\( -name '*.crt' -o -name '*.pem' \\) 2>/dev/null | head -n 50");
    const paths = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean).slice(0, 50);
    if (!paths.length) return [];
    return runSftp(server, credentials, async (sftp) => {
      const certificates: CertificateInfo[] = [];
      const now = Date.now();
      for (const listedPath of paths) {
        try {
          const realPath = await sftpRealpath(sftp, listedPath);
          if (!certRoots.some((root) => isWithinRoot(root, realPath))) continue;
          const stats = await sftpStat(sftp, realPath);
          if (!stats.isFile() || stats.size > MAX_TEXT_BYTES) continue;
          const pem = (await callbackValue<Buffer>((callback) => sftp.readFile(realPath, callback))).toString("utf8");
          const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
          for (const block of blocks.slice(0, 5)) {
            try {
              const cert = new X509Certificate(block);
              const validTo = new Date(cert.validTo);
              certificates.push({
                subject: cert.subject,
                issuer: cert.issuer,
                validFrom: new Date(cert.validFrom).toISOString(),
                validTo: validTo.toISOString(),
                daysRemaining: Math.floor((validTo.getTime() - now) / 86_400_000),
                source: listedPath,
                serialNumber: cert.serialNumber,
                thumbprint: cert.fingerprint || null,
              });
            } catch {
              // Certificado no válido dentro del archivo: se ignora.
            }
          }
        } catch {
          // Archivo ilegible o inexistente: se continúa con el resto.
        }
        if (certificates.length >= 200) break;
      }
      return certificates.slice(0, 200);
    });
  }

  async listPackages(server: ServerRecord, credentials: ServerCredentials, options: { filter?: string; limit: number }): Promise<PackageInfo[]> {
    const filter = (options.filter ?? "").trim();
    if (/[\u0000-\u001f\u007f]/.test(filter) || filter.length > 100) throw new Error("El filtro de paquetes no es válido");
    const limit = Math.min(Math.max(1, options.limit), 200);
    try {
      const raw = await this.execute(server, credentials, `{ if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='\${Package}|\${Version}\\n' 2>/dev/null; elif command -v rpm >/dev/null 2>&1; then rpm -qa --qf '%{NAME}|%{VERSION}-%{RELEASE}\\n' 2>/dev/null; fi; } | grep -i -F -e ${shellQuote(filter)} | head -n ${limit}`);
      return normalizePackages(parsePackages(raw, filter, limit), filter, limit);
    } catch (error) {
      if (error instanceof Error && /no encontró|not found/.test(error.message)) return [];
      throw error;
    }
  }

  async pendingUpdates(server: ServerRecord, credentials: ServerCredentials): Promise<PackageUpdate[]> {
    const command = "{ "
      + "if command -v apt-get >/dev/null 2>&1; then "
      + "LC_ALL=C apt list --upgradable 2>/dev/null | sed -n 's@^\\([^/]*\\)/\\([^ ]*\\) \\([^ ]*\\) \\([^ ]*\\) \\[upgradable from: \\(.*\\)\\]@\\1|\\5|\\3|\\2@p'; "
      + "elif command -v dnf >/dev/null 2>&1; then "
      + "LC_ALL=C dnf -q check-update 2>/dev/null | awk 'NF>=3 && $1 !~ /^Obsoleting|^Security|^Last/ { n=$1; sub(/\\.(x86_64|noarch|i686|aarch64|ppc64le|s390x|armv7hl)$/, \"\", n); print n\"|\"$2\"|\"$3 }' | head -n 200 | while IFS='|' read -r n av repo; do cur=$(rpm -q --qf '%{VERSION}-%{RELEASE}' \"$n\" 2>/dev/null | head -n 1 || true); printf '%s|%s|%s|%s\\n' \"$n\" \"$cur\" \"$av\" \"$repo\"; done; "
      + "elif command -v yum >/dev/null 2>&1; then "
      + "LC_ALL=C yum -q check-update 2>/dev/null | awk 'NF>=3 && $1 !~ /^Obsoleting|^Security|^Last/ { n=$1; sub(/\\.(x86_64|noarch|i686|aarch64|ppc64le|s390x|armv7hl)$/, \"\", n); print n\"|\"$2\"|\"$3 }' | head -n 200 | while IFS='|' read -r n av repo; do cur=$(rpm -q --qf '%{VERSION}-%{RELEASE}' \"$n\" 2>/dev/null | head -n 1 || true); printf '%s|%s|%s|%s\\n' \"$n\" \"$cur\" \"$av\" \"$repo\"; done; "
      + "elif command -v zypper >/dev/null 2>&1; then "
      + "LC_ALL=C zypper -q list-updates 2>/dev/null | awk -F'|' 'NF>=6 { for (i=1;i<=NF;i++) gsub(/^[ \\t]+|[ \\t]+$/, \"\", $i); if ($3 != \"\" && $3 != \"Name\" && $3 !~ /^-+$/) print $3\"|\"$4\"|\"$5\"|\"$2 }'; "
      + "fi; } | head -n 200 || true";
    const raw = await this.execute(server, credentials, command);
    return parsePendingUpdates(raw);
  }

  async listFirewallRules(server: ServerRecord, credentials: ServerCredentials, limit: number): Promise<FirewallRuleInfo[]> {
    const raw = await this.execute(server, credentials, "sudo -n /usr/local/sbin/infraops-firewall-helper rules 2>/dev/null | head -n 100 || true");
    return parseFirewallRules(raw, Math.min(Math.max(1, limit), 200));
  }

  async listScheduledTasks(server: ServerRecord, credentials: ServerCredentials, limit: number): Promise<ScheduledTaskInfo[]> {
    const raw = await this.execute(server, credentials, "printf '%s\\n' '--INFRAOPS-CRON--'; crontab -l 2>/dev/null | head -n 50; printf '%s\\n' '--INFRAOPS-TIMERS--'; systemctl list-timers --all --no-pager --no-legend 2>/dev/null | head -n 100");
    return parseScheduledTasks(raw, Math.min(Math.max(1, limit), 200));
  }

  async rebootRequired(server: ServerRecord, credentials: ServerCredentials): Promise<RebootStatus> {
    const raw = await this.execute(server, credentials, "if [ -f /var/run/reboot-required ]; then printf '%s\\n' 'required'; cat /var/run/reboot-required 2>/dev/null; fi; if [ -f /var/run/reboot-required.pkgs ]; then head -n 20 /var/run/reboot-required.pkgs 2>/dev/null; fi");
    return parseRebootStatus(raw);
  }

  async timeSync(server: ServerRecord, credentials: ServerCredentials): Promise<TimeSyncStatus> {
    const raw = await this.execute(server, credentials, "timedatectl show -p NTPSynchronized -p NTP -p Timezone 2>/dev/null || timedatectl 2>/dev/null | head -n 20");
    return parseTimeSync(raw);
  }

  async listConnections(server: ServerRecord, credentials: ServerCredentials, limit: number): Promise<NetworkConnectionInfo[]> {
    const raw = await this.execute(server, credentials, "ss -tnpH 2>/dev/null | head -n 200");
    return parseConnections(raw, Math.min(Math.max(1, limit), 200));
  }

  runAdminCommand(server: ServerRecord, credentials: ServerCredentials, command: AdminCommandId): Promise<string> {
    if (!Object.hasOwn(adminCommands, command)) return Promise.reject(new Error("La operación administrativa no está permitida"));
    return this.execute(server, credentials, adminCommands[command]);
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

  async exportEventLog(
    _server: ServerRecord,
    _credentials: ServerCredentials,
    request: { logName: "Application" | "System" | "Security"; level?: "critical" | "error" | "warning" | "info" | "debug"; since?: string; maxEvents: number; format: "jsonl" | "csv" },
  ) {
    return { supported: false, source: null, format: request.format, lineCount: 0, truncated: false, content: "" };
  }

  async getIisInventory() {
    return { supported: false, sites: [], appPools: [], applications: [], virtualDirectories: [] };
  }

  async getWindowsDetails() {
    return { supported: false, os: null, hardware: null, bios: null, licensing: [], physicalDisks: [] };
  }

  async getWindowsFeatures() {
    return { supported: false, source: null, features: [] };
  }

  async getWindowsVolumes() {
    return { supported: false, bitLockerAvailable: false, volumes: [] };
  }

  async getWindowsHotfixes() {
    return { supported: false, hotfixes: [] };
  }

  async getWindowsFirewallPolicy() {
    return { supported: false, profiles: [], rules: [], truncated: false };
  }

  async getWindowsVssInventory() {
    return { supported: false, vssAvailable: false, shadowCopies: [], shadowStorage: [] };
  }

  async getWindowsSessions() {
    return { supported: false, sessions: [] };
  }

  async getWindowsNetworkProfiles() {
    return { supported: false, profiles: [] };
  }

  async getWindowsLocalUsers() {
    return { supported: false, users: [], groups: [] };
  }

  async getWindowsUpdateCompliance() {
    return { supported: false, pending: [], history: [], rebootRequired: false, truncated: false, lastSearchAt: null };
  }

  async getWindowsDisksInventory() {
    return { supported: false, smartAvailable: false, disks: [] };
  }

  async getWindowsDiskQuotasInventory() {
    return { supported: false, quotasAvailable: false, quotas: [] };
  }

  async getWindowsCertificates() {
    return { supported: false, certificates: [] };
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
