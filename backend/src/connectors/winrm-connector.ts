import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { HealthSnapshot, ServerCredentials, ServerRecord, ServiceAction, ServiceInfo } from "../types/domain.js";
import type {
  CertificateInfo,
  ConnectorCapability,
  CreateFolderRequest,
  CreateSharedFolderRequest,
  DiskUsageEntry,
  FileOperationResult,
  FilePermissionInfo,
  FirewallRuleCreateRequest,
  FirewallRuleInfo,
  FirewallRuleSnapshot,
  FirewallRuleUpdateRequest,
  FolderUsage,
  IisApplicationInfo,
  IisAppPoolInfo,
  IisAppPoolStartModeState,
  IisAppPoolState,
  IisBindingState,
  IisInventory,
  IisResourceState,
  IisSiteInfo,
  IisSiteState,
  IisVirtualDirectoryInfo,
  ListeningPort,
  LocalGroupMemberState,
  LocalUserEnabledState,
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
  RdpEnabledState,
  RebootStatus,
  RemoteDirectoryListing,
  RemoteFileSearchRequest,
  RemoteFileSearchResult,
  RemotePathRequest,
  RemoteTextFile,
  ScheduledTaskDefinition,
  ScheduledTaskInfo,
  ScheduledTaskSnapshot,
  ScheduledWindowsPowerState,
  ServerConnector,
  ServerDiagnosticsConnector,
  ServerFilesConnector,
  ServerInventoryConnector,
  WindowsBiosDetails,
  WindowsCertificateConnector,
  LinuxQuotaInventory,
  LinuxSecurityInventory,
  LinuxSharesInventory,
  LinuxAppsInventory,
  LinuxBackupInventory,
  LinuxRepositoriesInventory,
  LinuxHardeningInventory,
  LinuxLogInventory,
  LinuxNetworkInventory,
  LinuxTlsInventory,
  LinuxSshConfigInventory,
  LinuxStorageInventory,
  LinuxSystemInventory,
  LinuxWebInventory,
  WindowsCertificateInfo,
  WindowsCertificatesInventory,
  WindowsCertificateState,
  WindowsDetails,
  WindowsFeaturesInventory,
  WindowsFirewallConnector,
  WindowsFirewallPolicy,
  WindowsFirewallProfileName,
  WindowsFirewallProfileState,
  WindowsHardwareDetails,
  WindowsHotfixesInventory,
  WindowsIdentityConnector,
  WindowsIisConnector,
  WindowsDiskQuotaEntry,
  WindowsDiskQuotasInventory,
  WindowsDisksInventory,
  WindowsLicenseInfo,
  WindowsLocalGroupInfo,
  WindowsLocalUserInfo,
  WindowsLocalUsersInventory,
  WindowsLocalUserState,
  WindowsNetworkProfileCategory,
  WindowsNetworkProfileInfo,
  WindowsNetworkProfileState,
  WindowsNetworkProfilesInventory,
  WindowsOsDetails,
  WindowsPhysicalDiskInfo,
  WindowsPowerAction,
  WindowsPowerConnector,
  WindowsRegistryConnector,
  WindowsRegistrySetting,
  WindowsRegistryValueState,
  WindowsProcessConnector,
  WindowsProcessState,
  WindowsScheduledTaskConnector,
  WindowsServiceConnector,
  WindowsUpdateCategoryKey,
  WindowsUpdateCompliance,
  WindowsUpdateComplianceUpdate,
  WindowsUpdateConnector,
  WindowsUpdateHistoryEntry,
  WindowsUpdateInstallResult,
  WindowsUpdateSeverity,
  WindowsUpdateStatus,
  WindowsUpdateStatusEntry,
  FirewallRuleState,
  ScheduledTaskState,
  SetPermissionsRequest,
  SharedFolderInfo,
  SystemAccounts,
  SystemInfo,
  TimeSyncStatus,
  WindowsServiceAction,
  WindowsServiceStartupType,
  WindowsServiceState,
  WindowsEventLogExport,
  WindowsEventLogLevel,
  WindowsSessionInfo,
  WindowsSessionsInventory,
  WindowsStorageConnector,
  WindowsStorageDiskInfo,
  WindowsVolumeCreationState,
  WindowsVolumeExtendState,
  WindowsVssInventory,
  WindowsVolumesInventory,
  WindowsRestorePointState,
  ApprovedPowerShellRequest,
  ApprovedPowerShellResult,
  WindowsApprovedPowerShellConnector,
  WindowsRestorePointConnector,
} from "../interfaces/server-connector.js";
import { getApprovedPowerShellScript } from "../approved-powershell.js";
import { validateNetworkProbe } from "../network-probe.js";
import { asArray, asBool, asObject, isConfirmedTrue, textOrNull } from "./result-coercion.js";
import { buildWinRmScript } from "./winrm-script.js";
import { config } from "../config.js";
import { isProtectedWindowsLocalUser, isProtectedWindowsProcess, isProtectedWindowsProgram, isProtectedWindowsService, windowsLocalGroupSids } from "../operations/catalog.js";
import { isReservedWindowsTask } from "../operations/windows/reserved-tasks.js";
import {
  applyProcessQuery,
  normalizeDiskUsage,
  normalizeListeningPorts,
  normalizeLogQuery,
  normalizeLogTail,
  normalizeNetworkInfo,
  normalizePortProcess,
  normalizeProcesses,
  normalizeProcessQuery,
  normalizeSearchQuery,
  normalizeSystemAccounts,
  normalizeSystemInfo,
  validatePort,
} from "./diagnostic-parsers.js";
import {
  MAX_TEXT_BYTES,
  normalizeCertificates,
  normalizeConnections,
  normalizeDirectoryListing,
  normalizeFileSearch,
  normalizeFirewallRules,
  normalizeFolderUsage,
  normalizeLogSearch,
  normalizeLogSources,
  normalizePackages,
  normalizePendingUpdates,
  normalizeRebootStatus,
  normalizeScheduledTasks,
  normalizeTextFile,
  normalizeTimeSync,
  validateSearchPattern,
} from "./operations-parsers.js";

export const winRmModes = [
  "connection", "health", "services", "service-action", "systemInfo", "ports", "processByPort", "processes", "diskUsage", "tailLog", "searchLogs", "logSources",
  "users", "network", "networkProbe", "listDirectory", "readTextFile", "searchFiles", "folderUsage", "getPermissions", "listShares", "createFolder", "writeTextFile", "copyPath",
  "movePath", "deletePath", "createSharedFolder", "setPermissions", "listCertificates", "listPackages", "pendingUpdates", "listFirewallRules", "listScheduledTasks", "rebootRequired", "timeSync", "listConnections",
  "windowsDetails", "firewallRuleState", "setFirewallRule", "firewallRuleExists", "firewallRuleSnapshot", "createFirewallRule", "updateFirewallRule", "deleteFirewallRule", "restoreFirewallRule", "scheduledTaskState", "setScheduledTask", "scheduledTaskRunState",
  "runScheduledTask", "scheduledTaskSnapshot", "registerScheduledTask", "unregisterScheduledTask", "restoreScheduledTask", "windowsProcessState", "terminateWindowsProcess", "windowsUpdateStatus", "installWindowsUpdates", "windowsUpdateCompliance", "installWindowsUpdatesByCategory", "scheduledPowerAction",
  "schedulePowerAction", "cancelScheduledPowerAction", "windowsRegistryValue", "setWindowsRegistryValue", "windowsFeatures", "windowsVolumes", "windowsHotfixes", "windowsFirewallPolicy", "windowsVss", "windowsSessions", "windowsFirewallProfiles", "windowsFirewallProfileState",
  "setWindowsFirewallProfileEnabled", "setWindowsFirewallProfileDefaults", "setWindowsFirewallProfileLogging", "windowsNetworkProfiles", "windowsNetworkProfileState", "setWindowsNetworkProfileCategory", "windowsDisks", "windowsDiskQuotas", "windowsVolumeExtendState", "extendWindowsVolume", "windowsCertificates", "windowsCertificateState",
  "importWindowsCertificate", "removeWindowsCertificate", "windowsServiceState", "setWindowsServiceControl", "setWindowsServiceStartupType", "localGroupMemberState", "setLocalGroupMember", "localUserState", "setLocalUserEnabled", "rdpState", "setRdpEnabled", "windowsLocalUserState",
  "createWindowsLocalUser", "setWindowsLocalUserPassword", "setWindowsLocalUserDescription", "removeWindowsLocalUser", "windowsLocalUsers", "iisSiteState", "setIisSiteState", "iisAppPoolState", "setIisAppPoolState", "recycleIisAppPool", "iisInventory", "iisBindingState",
  "addIisBinding", "removeIisBinding", "iisAppPoolStartMode", "setIisAppPoolStartMode", "exportEventLog", "approvedPowerShell", "windowsVolumeCreationState", "createWindowsVolume", "windowsRestorePointState", "createWindowsRestorePoint",
] as const;
export type WinRmMode = (typeof winRmModes)[number];

export type PowerShellRunner = (server: ServerRecord, credentials: ServerCredentials, mode: WinRmMode, extra?: Record<string, unknown>) => Promise<unknown>;

const MAX_WINRM_OUTPUT_BYTES = 256 * 1024;

const powershell = buildWinRmScript();

function runPowerShell(server: ServerRecord, credentials: ServerCredentials, mode: WinRmMode, extra: Record<string, unknown> = {}): Promise<unknown> {
  if (!credentials.password) return Promise.reject(new Error("WinRM requiere una contraseña de cuenta de servicio"));
  const payload = JSON.stringify({
    host: server.host,
    port: server.port,
    username: credentials.username,
    password: credentials.password,
    mode,
    request: extra,
  });
  let scriptDir: string;
  let scriptFile: string;
  try {
    // El script completo supera el límite de línea de comandos de Windows si se pasa
    // con -EncodedCommand; se ejecuta desde un archivo temporal corto.
    scriptDir = mkdtempSync(join(tmpdir(), "infraops-winrm-"));
    scriptFile = join(scriptDir, "winrm.ps1");
    writeFileSync(scriptFile, "\uFEFF" + powershell, { encoding: "utf8", mode: 0o600 });
  } catch (error) {
    return Promise.reject(error instanceof Error ? error : new Error("No se pudo preparar el script WinRM"));
  }
  return new Promise((resolve, reject) => {
    let cleaned = false;
    const cleanup = () => {
      if (cleaned) return;
      cleaned = true;
      try { rmSync(scriptDir, { recursive: true, force: true }); } catch { /* el archivo temporal se limpia al salir */ }
    };
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(config.powershellBin, [
        "-NoLogo", "-NoProfile", "-NonInteractive",
        ...(process.platform === "win32" ? ["-ExecutionPolicy", "Bypass"] : []),
        "-File", scriptFile,
      ], {
        windowsHide: true,
        env: { ...process.env, INFRAOPS_WINRM_PAYLOAD: payload },
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (error) {
      cleanup();
      reject(error);
      return;
    }
    let stdout = "";
    let stderr = "";
    let outputBytes = 0;
    let settled = false;
    const finish = (error: Error | null, value?: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      if (error) reject(error);
      else resolve(value);
    };
    const commandTimeoutMs = mode === "installWindowsUpdates" || mode === "installWindowsUpdatesByCategory" ? 900_000 : 45_000;
    const timeout = setTimeout(() => {
      child.kill();
      finish(new Error("La conexión WinRM excedió el tiempo límite"));
    }, commandTimeoutMs);
    const acceptOutput = (chunk: Buffer, target: "stdout" | "stderr"): boolean => {
      outputBytes += chunk.length;
      if (outputBytes > MAX_WINRM_OUTPUT_BYTES) {
        child.kill();
        finish(new Error("La respuesta WinRM superó el tamaño permitido"));
        return false;
      }
      if (target === "stdout") stdout += chunk.toString("utf8");
      else stderr += chunk.toString("utf8");
      return true;
    };
    child.stdout?.on("data", (chunk: Buffer) => { acceptOutput(chunk, "stdout"); });
    child.stderr?.on("data", (chunk: Buffer) => { acceptOutput(chunk, "stderr"); });
    child.on("error", (error) => {
      finish(error);
      cleanup();
    });
    child.on("close", (code) => {
      if (!settled) {
        if (code !== 0) finish(new Error(stderr.slice(0, 500) || "Falló la conexión WinRM sobre TLS"));
        else {
          try { finish(null, JSON.parse(stdout.trim()) as unknown); }
          catch { finish(new Error("WinRM devolvió una respuesta no válida")); }
        }
      }
      cleanup();
    });
  });
}

export class WinRmConnector implements ServerConnector, ServerDiagnosticsConnector, ServerFilesConnector, ServerInventoryConnector, WindowsServiceConnector, WindowsFirewallConnector, WindowsScheduledTaskConnector, WindowsIisConnector, WindowsIdentityConnector, WindowsProcessConnector, WindowsUpdateConnector, WindowsPowerConnector, WindowsRegistryConnector, WindowsStorageConnector, WindowsCertificateConnector, WindowsRestorePointConnector, WindowsApprovedPowerShellConnector {
  readonly capabilities: readonly ConnectorCapability[] = ["diagnostics", "files", "inventory", "windows.service", "windows.firewall", "windows.scheduled_task", "windows.iis", "windows.identity", "windows.process", "windows.update", "windows.power", "windows.registry", "windows.storage", "windows.certificate", "windows.vss", "windows.approved_powershell"];

  constructor(private readonly run: PowerShellRunner = (server, credentials, mode, extra) => runPowerShell(server, credentials, mode, extra)) {}

  async checkConnection(server: ServerRecord, credentials: ServerCredentials): Promise<void> {
    const result = await this.run(server, credentials, "connection");
    if (!isConfirmedTrue(result)) {
      throw new Error(`WinRM no confirmó la conexión (respuesta: ${JSON.stringify(result).slice(0, 200)})`);
    }
  }

  health(server: ServerRecord, credentials: ServerCredentials): Promise<HealthSnapshot> {
    return this.run(server, credentials, "health") as Promise<HealthSnapshot>;
  }

  async listServices(server: ServerRecord, credentials: ServerCredentials): Promise<ServiceInfo[]> {
    return asArray<ServiceInfo>(await this.run(server, credentials, "services"));
  }

  changeService(server: ServerRecord, credentials: ServerCredentials, serviceName: string, action: ServiceAction): Promise<string> {
    return this.run(server, credentials, "service-action", { serviceName, action }) as Promise<string>;
  }

  private validateOperationName(value: string, label: string): void {
    if (!value || value.length > 200 || /[\u0000-\u001f\u007f*?]/.test(value)) throw new Error(`${label} no es válido`);
  }

  private validateWindowsProcessPid(pid: number): void {
    if (!Number.isInteger(pid) || pid < 1 || pid > 2147483647) throw new Error("El PID del proceso no es válido");
  }

  private validateWindowsProcessName(processName: string): void {
    if (!/^[A-Za-z0-9_.() -]{1,260}$/.test(processName) || /[\u0000-\u001f\u007f*?]/.test(processName) || isProtectedWindowsProcess(processName)) {
      throw new Error("El nombre del proceso no es válido");
    }
  }

  private normalizeWindowsProcessState(result: Record<string, unknown>, pid: number): WindowsProcessState {
    return {
      pid,
      exists: asBool(result.exists),
      name: result.name === null || result.name === undefined || result.name === "" ? null : String(result.name),
    };
  }

  async getWindowsProcessState(server: ServerRecord, credentials: ServerCredentials, pid: number): Promise<WindowsProcessState> {
    this.validateWindowsProcessPid(pid);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsProcessState", { pid }), {});
    return this.normalizeWindowsProcessState(result, pid);
  }

  async terminateWindowsProcess(server: ServerRecord, credentials: ServerCredentials, pid: number, expectedName: string): Promise<WindowsProcessState> {
    this.validateWindowsProcessPid(pid);
    this.validateWindowsProcessName(expectedName);
    const current = await this.getWindowsProcessState(server, credentials, pid);
    if (!current.exists) throw new Error("El proceso no existe");
    if (!current.name || current.name.toLowerCase() !== expectedName.toLowerCase()) throw new Error("El PID no corresponde al proceso indicado");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "terminateWindowsProcess", { pid }), {});
    return this.normalizeWindowsProcessState(result, pid);
  }

  private normalizeWindowsUpdateKbs(kbArticleIds: string[]): string[] {
    if (!Array.isArray(kbArticleIds) || kbArticleIds.length < 1 || kbArticleIds.length > 10) throw new Error("Indica entre 1 y 10 actualizaciones KB");
    const normalized: string[] = [];
    for (const value of kbArticleIds) {
      if (typeof value !== "string" || !/^KB\d{5,8}$/i.test(value.trim())) throw new Error("El identificador de actualización KB no es válido");
      const kb = value.trim().toUpperCase();
      if (normalized.includes(kb)) throw new Error("No repitas identificadores KB");
      normalized.push(kb);
    }
    return normalized;
  }

  async getWindowsUpdateStatus(server: ServerRecord, credentials: ServerCredentials, kbArticleIds: string[]): Promise<WindowsUpdateStatus> {
    const kbs = this.normalizeWindowsUpdateKbs(kbArticleIds);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsUpdateStatus", { kbArticleIds: kbs }), {});
    const rawUpdates = Array.isArray(result.updates) ? result.updates : [];
    const updates: WindowsUpdateStatusEntry[] = kbs.map((kb) => {
      const found = rawUpdates.map((item) => asObject<Record<string, unknown>>(item, {})).find((item) => String(item.kb ?? "").toUpperCase() === kb);
      return {
        kb,
        title: found?.title === null || found?.title === undefined || found?.title === "" ? null : String(found.title),
        pending: asBool(found?.pending),
        installed: asBool(found?.installed),
      };
    });
    return { updates };
  }

  async installWindowsUpdates(server: ServerRecord, credentials: ServerCredentials, kbArticleIds: string[]): Promise<WindowsUpdateInstallResult> {
    const kbs = this.normalizeWindowsUpdateKbs(kbArticleIds);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "installWindowsUpdates", { kbArticleIds: kbs }), {});
    return {
      installed: Array.isArray(result.installed) ? result.installed.map(String).slice(0, 10) : [],
      rebootRequired: asBool(result.rebootRequired),
    };
  }

  private normalizeWindowsUpdateSeverity(value: unknown): WindowsUpdateSeverity {
    const text = String(value ?? "").toLowerCase();
    if (text === "critical" || text === "important" || text === "moderate" || text === "low") return text;
    return "unspecified";
  }

  async getWindowsUpdateCompliance(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsUpdateCompliance> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsUpdateCompliance"), {});
    const toText = (value: unknown, maxLength = 300): string | null => textOrNull(value, maxLength);
    const toBool = (value: unknown): boolean => asBool(value);
    const toSize = (value: unknown): number | null => {
      if (value === null || value === undefined || value === "") return null;
      const numeric = Number(value);
      return Number.isFinite(numeric) && numeric >= 0 ? Math.round(numeric) : null;
    };
    const pending: WindowsUpdateComplianceUpdate[] = (Array.isArray(result.pending) ? result.pending : []).slice(0, 100).map((item) => {
      const update = asObject<Record<string, unknown>>(item, {});
      return {
        kb: toText(update.kb, 32),
        title: String(update.title ?? "").slice(0, 300),
        categories: (Array.isArray(update.categories) ? update.categories : []).slice(0, 20).map((entry) => String(entry).slice(0, 200)).filter((entry) => entry.length > 0),
        categoryIds: (Array.isArray(update.categoryIds) ? update.categoryIds : []).slice(0, 20).map((entry) => String(entry).slice(0, 80)).filter((entry) => entry.length > 0),
        severity: toText(update.severity, 64),
        severityKey: this.normalizeWindowsUpdateSeverity(update.severityKey),
        requiresReboot: toBool(update.requiresReboot),
        isDownloaded: toBool(update.isDownloaded),
        eulaAccepted: toBool(update.eulaAccepted),
        sizeBytes: toSize(update.sizeBytes),
      };
    }).filter((update) => update.title.length > 0 || update.kb !== null);
    const history: WindowsUpdateHistoryEntry[] = (Array.isArray(result.history) ? result.history : []).slice(0, 20).map((item) => {
      const entry = asObject<Record<string, unknown>>(item, {});
      return {
        title: String(entry.title ?? "").slice(0, 300),
        date: toText(entry.date, 64),
        operation: toText(entry.operation, 32),
        resultCode: toText(entry.resultCode, 32),
        kb: toText(entry.kb, 32),
      };
    });
    return {
      supported: asBool(result.supported),
      pending,
      history,
      rebootRequired: toBool(result.rebootRequired),
      truncated: toBool(result.truncated),
      lastSearchAt: toText(result.lastSearchAt, 64),
    };
  }

  async installWindowsUpdatesByCategory(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { category: WindowsUpdateCategoryKey; maxUpdates: number },
  ): Promise<WindowsUpdateInstallResult> {
    if (input.category !== "security" && input.category !== "critical" && input.category !== "definition") {
      throw new Error("La categoría de actualizaciones no es válida");
    }
    if (!Number.isInteger(input.maxUpdates) || input.maxUpdates < 1 || input.maxUpdates > 20) {
      throw new Error("El máximo de actualizaciones debe estar entre 1 y 20");
    }
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "installWindowsUpdatesByCategory", {
      category: input.category,
      maxUpdates: input.maxUpdates,
    }), {});
    return {
      installed: Array.isArray(result.installed) ? result.installed.map(String).slice(0, 100) : [],
      rebootRequired: asBool(result.rebootRequired),
    };
  }

  private normalizeScheduledPowerState(result: Record<string, unknown>): ScheduledWindowsPowerState {
    const scheduled = asBool(result.scheduled);
    const rawAction = String(result.action ?? "");
    const action = rawAction === "restart" || rawAction === "shutdown" ? rawAction : null;
    const scheduledAt = result.scheduledAt === null || result.scheduledAt === undefined || result.scheduledAt === ""
      ? null
      : String(result.scheduledAt);
    return { scheduled, action: scheduled ? action : null, scheduledAt: scheduled ? scheduledAt : null };
  }

  private validatePowerAction(action: string): asserts action is WindowsPowerAction {
    if (action !== "restart" && action !== "shutdown") throw new Error("La acción de energía no es válida");
  }

  private validatePowerDelay(delaySeconds: number): void {
    if (!Number.isInteger(delaySeconds) || delaySeconds < 30 || delaySeconds > 3600) {
      throw new Error("El aviso de energía debe estar entre 30 y 3600 segundos");
    }
  }

  async getScheduledPowerAction(server: ServerRecord, credentials: ServerCredentials): Promise<ScheduledWindowsPowerState> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "scheduledPowerAction"), {});
    return this.normalizeScheduledPowerState(result);
  }

  async schedulePowerAction(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { action: WindowsPowerAction; delaySeconds: number },
  ): Promise<ScheduledWindowsPowerState> {
    this.validatePowerAction(input.action);
    this.validatePowerDelay(input.delaySeconds);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "schedulePowerAction", {
      action: input.action,
      delaySeconds: input.delaySeconds,
    }), {});
    const state = this.normalizeScheduledPowerState(result);
    if (!state.scheduled || state.action !== input.action) {
      throw new Error("Windows no confirmó la programación de la acción de energía");
    }
    return state;
  }

  async cancelScheduledPowerAction(server: ServerRecord, credentials: ServerCredentials): Promise<ScheduledWindowsPowerState> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "cancelScheduledPowerAction"), {});
    const state = this.normalizeScheduledPowerState(result);
    if (state.scheduled) throw new Error("Windows no confirmó la cancelación de la acción de energía");
    return state;
  }

  private validateRegistrySetting(setting: string): asserts setting is WindowsRegistrySetting {
    if (setting !== "clear_pagefile_at_shutdown" && setting !== "limit_blank_password_use" && setting !== "restrict_null_session_access") {
      throw new Error("La configuración del Registro no está permitida");
    }
  }

  private normalizeRegistryState(result: Record<string, unknown>, setting: WindowsRegistrySetting): WindowsRegistryValueState {
    const exists = asBool(result.exists);
    const numeric = Number(result.value);
    const value = exists && Number.isInteger(numeric) && (numeric === 0 || numeric === 1) ? numeric : null;
    return { setting, exists, value };
  }

  async getWindowsRegistryValue(server: ServerRecord, credentials: ServerCredentials, setting: WindowsRegistrySetting): Promise<WindowsRegistryValueState> {
    this.validateRegistrySetting(setting);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsRegistryValue", { setting }), {});
    return this.normalizeRegistryState(result, setting);
  }

  async setWindowsRegistryValue(
    server: ServerRecord,
    credentials: ServerCredentials,
    setting: WindowsRegistrySetting,
    state: { exists: boolean; value: number | null },
  ): Promise<WindowsRegistryValueState> {
    this.validateRegistrySetting(setting);
    if (state.exists && (state.value !== 0 && state.value !== 1)) {
      throw new Error("El valor del Registro permitido debe ser 0 o 1");
    }
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsRegistryValue", {
      setting,
      state: { exists: state.exists === true, value: state.exists ? state.value : null },
    }), {});
    return this.normalizeRegistryState(result, setting);
  }

  private validateWindowsServiceName(serviceName: string): void {
    if (!/^[A-Za-z0-9_.@$() -]{1,200}$/.test(serviceName) || isProtectedWindowsService(serviceName)) {
      throw new Error("El nombre del servicio de Windows no es válido");
    }
  }

  private normalizeWindowsServiceState(result: Record<string, unknown>, serviceName: string): WindowsServiceState {
    const status = String(result.status ?? "unknown").toLowerCase();
    const rawMode = String(result.startMode ?? "unknown").toLowerCase();
    const startMode = rawMode === "auto" ? "automatic" : rawMode;
    return { serviceName: String(result.serviceName ?? serviceName), status, startMode };
  }

  async getWindowsServiceState(server: ServerRecord, credentials: ServerCredentials, serviceName: string): Promise<WindowsServiceState> {
    this.validateWindowsServiceName(serviceName);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsServiceState", { serviceName }), {});
    return this.normalizeWindowsServiceState(result, serviceName);
  }

  async setWindowsServiceState(server: ServerRecord, credentials: ServerCredentials, serviceName: string, action: WindowsServiceAction): Promise<WindowsServiceState> {
    this.validateWindowsServiceName(serviceName);
    if (!["start", "stop", "restart"].includes(action)) throw new Error("La acción del servicio no es válida");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsServiceControl", { serviceName, action }), {});
    return this.normalizeWindowsServiceState(result, serviceName);
  }

  async setWindowsServiceStartupType(server: ServerRecord, credentials: ServerCredentials, serviceName: string, startupType: WindowsServiceStartupType): Promise<WindowsServiceState> {
    this.validateWindowsServiceName(serviceName);
    if (!["automatic", "manual", "disabled"].includes(startupType)) throw new Error("El tipo de inicio del servicio no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsServiceStartupType", { serviceName, startupType }), {});
    return this.normalizeWindowsServiceState(result, serviceName);
  }

  async firewallRuleExists(server: ServerRecord, credentials: ServerCredentials, ruleName: string): Promise<{ exists: boolean; count: number }> {
    this.validateOperationName(ruleName, "El nombre de la regla de firewall");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "firewallRuleExists", { ruleName }), {});
    const count = Number(result.count ?? (result.exists ? 1 : 0));
    return { exists: count > 0 || result.exists === true, count: Number.isFinite(count) ? count : 0 };
  }

  async getFirewallRuleSnapshot(server: ServerRecord, credentials: ServerCredentials, ruleName: string): Promise<FirewallRuleSnapshot> {
    this.validateOperationName(ruleName, "El nombre de la regla de firewall");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "firewallRuleSnapshot", { ruleName }), {});
    const optionalText = (key: string) => result[key] === null || result[key] === undefined ? null : String(result[key]);
    return {
      name: String(result.name ?? ruleName),
      enabled: asBool(result.enabled),
      direction: optionalText("direction"),
      action: optionalText("action"),
      profile: optionalText("profile"),
      protocol: optionalText("protocol"),
      localPort: optionalText("localPort"),
      remoteAddress: optionalText("remoteAddress"),
      program: optionalText("program"),
      service: optionalText("service"),
      description: optionalText("description"),
    };
  }

  async restoreFirewallRule(server: ServerRecord, credentials: ServerCredentials, snapshot: FirewallRuleSnapshot): Promise<FirewallRuleState> {
    if (!snapshot || typeof snapshot !== "object" || typeof snapshot.name !== "string" || !snapshot.direction || !snapshot.action) {
      throw new Error("El snapshot de la regla de firewall no es válido");
    }
    this.validateOperationName(snapshot.name, "El nombre de la regla de firewall");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "restoreFirewallRule", { snapshot }), {});
    return {
      name: String(result.name ?? snapshot.name),
      enabled: asBool(result.enabled),
      profile: result.profile === null || result.profile === undefined ? snapshot.profile : String(result.profile),
      direction: result.direction === null || result.direction === undefined ? snapshot.direction : String(result.direction),
      action: result.action === null || result.action === undefined ? snapshot.action : String(result.action),
    };
  }

  async createFirewallRule(server: ServerRecord, credentials: ServerCredentials, input: FirewallRuleCreateRequest): Promise<FirewallRuleState> {
    this.validateOperationName(input.ruleName, "El nombre de la regla de firewall");
    if (!["inbound", "outbound"].includes(input.direction)) throw new Error("La dirección de la regla no es válida");
    if (!["allow", "block"].includes(input.action)) throw new Error("La acción de la regla no es válida");
    if (!["tcp", "udp", "icmpv4"].includes(input.protocol)) throw new Error("El protocolo de la regla no es válido");
    if (!["any", "domain", "private", "public"].includes(input.profile)) throw new Error("El perfil de la regla no es válido");
    if (input.localPort !== undefined) {
      const port = Number(input.localPort);
      if (!/^\d{1,5}$/.test(input.localPort) || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error("El puerto local no es válido");
      if (input.protocol === "icmpv4") throw new Error("ICMPv4 no usa puerto local");
    }
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "createFirewallRule", {
      ruleName: input.ruleName,
      direction: input.direction,
      action: input.action,
      protocol: input.protocol,
      ...(input.localPort !== undefined ? { localPort: input.localPort } : {}),
      profile: input.profile,
    }), {});
    return {
      name: String(result.name ?? input.ruleName),
      enabled: asBool(result.enabled),
      profile: result.profile === null || result.profile === undefined ? String(input.profile) : String(result.profile),
      direction: result.direction === null || result.direction === undefined ? String(input.direction) : String(result.direction),
      action: result.action === null || result.action === undefined ? String(input.action) : String(result.action),
    };
  }

  async updateFirewallRule(server: ServerRecord, credentials: ServerCredentials, ruleName: string, changes: FirewallRuleUpdateRequest): Promise<FirewallRuleState> {
    this.validateOperationName(ruleName, "El nombre de la regla de firewall");
    if (changes.action === undefined && changes.profile === undefined) throw new Error("Indica al menos un cambio de la regla de firewall");
    if (changes.action !== undefined && changes.action !== "allow" && changes.action !== "block") throw new Error("La acción de la regla no es válida");
    if (changes.profile !== undefined && !["any", "domain", "private", "public"].includes(changes.profile)) throw new Error("El perfil de la regla no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "updateFirewallRule", {
      ruleName,
      ...(changes.action !== undefined ? { action: changes.action } : {}),
      ...(changes.profile !== undefined ? { profile: changes.profile } : {}),
    }), {});
    return {
      name: String(result.name ?? ruleName),
      enabled: asBool(result.enabled),
      profile: result.profile === null || result.profile === undefined ? null : String(result.profile),
      direction: result.direction === null || result.direction === undefined ? null : String(result.direction),
      action: result.action === null || result.action === undefined ? null : String(result.action),
    };
  }

  async deleteFirewallRule(server: ServerRecord, credentials: ServerCredentials, ruleName: string): Promise<void> {
    this.validateOperationName(ruleName, "El nombre de la regla de firewall");
    await this.run(server, credentials, "deleteFirewallRule", { ruleName });
  }

  private validateWindowsLocalUserName(userName: string): void {
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(userName) || isProtectedWindowsLocalUser(userName)) {
      throw new Error("El usuario local de Windows no es válido");
    }
  }

  private validateIisResourceName(name: string, label: string): void {
    if (!/^[A-Za-z0-9_.() -]{1,200}$/.test(name) || /[\u0000-\u001f\u007f*?]/.test(name)) {
      throw new Error(`${label} no es válido`);
    }
  }

  private validateIisState(state: IisResourceState): void {
    if (state !== "started" && state !== "stopped") throw new Error("El estado del recurso IIS no es válido");
  }

  async getIisSiteState(server: ServerRecord, credentials: ServerCredentials, siteName: string): Promise<IisSiteState> {
    this.validateIisResourceName(siteName, "El nombre del sitio IIS");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "iisSiteState", { siteName }), {});
    return { siteName: String(result.siteName ?? siteName), state: String(result.state ?? "unknown").toLowerCase() };
  }

  async setIisSiteState(server: ServerRecord, credentials: ServerCredentials, siteName: string, state: IisResourceState): Promise<IisSiteState> {
    this.validateIisResourceName(siteName, "El nombre del sitio IIS");
    this.validateIisState(state);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setIisSiteState", { siteName, state }), {});
    return { siteName: String(result.siteName ?? siteName), state: String(result.state ?? "unknown").toLowerCase() };
  }

  async getIisAppPoolState(server: ServerRecord, credentials: ServerCredentials, appPoolName: string): Promise<IisAppPoolState> {
    this.validateIisResourceName(appPoolName, "El nombre del pool IIS");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "iisAppPoolState", { appPoolName }), {});
    return { appPoolName: String(result.appPoolName ?? appPoolName), state: String(result.state ?? "unknown").toLowerCase() };
  }

  async setIisAppPoolState(server: ServerRecord, credentials: ServerCredentials, appPoolName: string, state: IisResourceState): Promise<IisAppPoolState> {
    this.validateIisResourceName(appPoolName, "El nombre del pool IIS");
    this.validateIisState(state);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setIisAppPoolState", { appPoolName, state }), {});
    return { appPoolName: String(result.appPoolName ?? appPoolName), state: String(result.state ?? "unknown").toLowerCase() };
  }

  async recycleIisAppPool(server: ServerRecord, credentials: ServerCredentials, appPoolName: string): Promise<IisAppPoolState> {
    this.validateIisResourceName(appPoolName, "El nombre del pool IIS");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "recycleIisAppPool", { appPoolName }), {});
    return { appPoolName: String(result.appPoolName ?? appPoolName), state: String(result.state ?? "unknown").toLowerCase() };
  }

  private validateIisProtocol(protocol: string): asserts protocol is "http" | "https" {
    if (protocol !== "http" && protocol !== "https") throw new Error("El protocolo del binding IIS no es válido");
  }

  private validateIisPort(port: number): void {
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("El puerto del binding IIS no es válido");
  }

  private normalizeIisHostHeader(hostHeader: string | null | undefined): string | null {
    if (hostHeader === null || hostHeader === undefined) return null;
    const value = String(hostHeader).trim().toLowerCase();
    if (value === "") return null;
    if (value.length > 253 || !/^(\*\.)?[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(value) || value.includes("..")) {
      throw new Error("El host del binding IIS no es válido");
    }
    return value;
  }

  private normalizeIisCertificateThumbprint(thumbprint: string | null | undefined): string | null {
    if (thumbprint === null || thumbprint === undefined || String(thumbprint).trim() === "") return null;
    const normalized = String(thumbprint).replace(/[\s:]/g, "").toUpperCase();
    if (!/^[0-9A-F]{40}$/.test(normalized)) throw new Error("La huella del certificado del binding IIS no es válida");
    return normalized;
  }

  private normalizeIisBindingInput(input: { siteName: string; protocol: "http" | "https"; port: number; hostHeader: string | null }): {
    siteName: string;
    protocol: "http" | "https";
    port: number;
    hostHeader: string | null;
  } {
    this.validateIisResourceName(input.siteName, "El nombre del sitio IIS");
    this.validateIisProtocol(input.protocol);
    this.validateIisPort(input.port);
    return {
      siteName: input.siteName,
      protocol: input.protocol,
      port: input.port,
      hostHeader: this.normalizeIisHostHeader(input.hostHeader),
    };
  }

  private normalizeIisBindingState(result: Record<string, unknown>, input: { siteName: string; protocol: "http" | "https"; port: number; hostHeader: string | null }): IisBindingState {
    const protocol = result.protocol === "https" ? "https" : result.protocol === "http" ? "http" : input.protocol;
    const portValue = Number(result.port);
    return {
      siteName: String(result.siteName ?? input.siteName),
      protocol,
      port: Number.isInteger(portValue) && portValue >= 1 && portValue <= 65535 ? portValue : input.port,
      hostHeader: this.normalizeIisHostHeader(result.hostHeader === null || result.hostHeader === undefined ? input.hostHeader : String(result.hostHeader)),
      exists: asBool(result.exists),
      certificateThumbprint: result.certificateThumbprint === null || result.certificateThumbprint === undefined || result.certificateThumbprint === ""
        ? null
        : String(result.certificateThumbprint).replace(/[\s:]/g, "").toUpperCase().slice(0, 64),
    };
  }

  async getIisBindingState(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { siteName: string; protocol: "http" | "https"; port: number; hostHeader: string | null },
  ): Promise<IisBindingState> {
    const normalized = this.normalizeIisBindingInput(input);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "iisBindingState", normalized), {});
    return this.normalizeIisBindingState(result, normalized);
  }

  async addIisBinding(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { siteName: string; protocol: "http" | "https"; port: number; hostHeader: string | null; certificateThumbprint: string | null },
  ): Promise<IisBindingState> {
    const normalized = this.normalizeIisBindingInput(input);
    const thumbprint = this.normalizeIisCertificateThumbprint(input.certificateThumbprint);
    if (normalized.protocol === "https" && !thumbprint) throw new Error("El binding HTTPS requiere un certificado");
    if (normalized.protocol === "http" && thumbprint) throw new Error("El binding HTTP no usa certificado");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "addIisBinding", {
      ...normalized,
      certificateThumbprint: thumbprint,
    }), {});
    const state = this.normalizeIisBindingState(result, normalized);
    if (!state.exists) throw new Error("No se pudo verificar el binding IIS creado");
    if (thumbprint && state.certificateThumbprint && state.certificateThumbprint !== thumbprint) {
      throw new Error("El certificado del binding IIS no coincide con el solicitado");
    }
    return state;
  }

  async removeIisBinding(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { siteName: string; protocol: "http" | "https"; port: number; hostHeader: string | null },
  ): Promise<IisBindingState> {
    const normalized = this.normalizeIisBindingInput(input);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "removeIisBinding", normalized), {});
    const state = this.normalizeIisBindingState(result, normalized);
    if (state.exists) throw new Error("No se pudo verificar la eliminación del binding IIS");
    return state;
  }

  private normalizeIisAppPoolStartMode(value: unknown): "ondemand" | "alwaysrunning" {
    const text = String(value ?? "").toLowerCase();
    return text === "alwaysrunning" || text === "always_running" ? "alwaysrunning" : "ondemand";
  }

  async getIisAppPoolStartMode(server: ServerRecord, credentials: ServerCredentials, appPoolName: string): Promise<IisAppPoolStartModeState> {
    this.validateIisResourceName(appPoolName, "El nombre del pool IIS");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "iisAppPoolStartMode", { appPoolName }), {});
    return {
      appPoolName: String(result.appPoolName ?? appPoolName),
      startMode: this.normalizeIisAppPoolStartMode(result.startMode),
    };
  }

  async setIisAppPoolStartMode(server: ServerRecord, credentials: ServerCredentials, appPoolName: string, startMode: "ondemand" | "alwaysrunning"): Promise<IisAppPoolStartModeState> {
    this.validateIisResourceName(appPoolName, "El nombre del pool IIS");
    if (startMode !== "ondemand" && startMode !== "alwaysrunning") throw new Error("El modo de inicio del pool IIS no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setIisAppPoolStartMode", { appPoolName, startMode }), {});
    return {
      appPoolName: String(result.appPoolName ?? appPoolName),
      startMode: this.normalizeIisAppPoolStartMode(result.startMode ?? startMode),
    };
  }

  async getWindowsDetails(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsDetails> {
    const raw = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsDetails"), {});
    const textOrNull = (value: unknown) => value === null || value === undefined || value === "" ? null : String(value);
    const osRaw = raw.os === null || raw.os === undefined ? null : asObject<Record<string, unknown>>(raw.os, {});
    const os: WindowsOsDetails | null = osRaw ? {
      caption: String(osRaw.caption ?? ""),
      version: String(osRaw.version ?? ""),
      build: String(osRaw.build ?? ""),
      architecture: String(osRaw.architecture ?? ""),
      installedAt: textOrNull(osRaw.installedAt),
      lastBootAt: textOrNull(osRaw.lastBootAt),
    } : null;
    const hardwareRaw = raw.hardware === null || raw.hardware === undefined ? null : asObject<Record<string, unknown>>(raw.hardware, {});
    const hardware: WindowsHardwareDetails | null = hardwareRaw ? {
      manufacturer: textOrNull(hardwareRaw.manufacturer),
      model: textOrNull(hardwareRaw.model),
      totalMemoryBytes: typeof hardwareRaw.totalMemoryBytes === "number" ? hardwareRaw.totalMemoryBytes : null,
      processorNames: Array.isArray(hardwareRaw.processorNames) ? hardwareRaw.processorNames.map(String).slice(0, 20) : [],
    } : null;
    const biosRaw = raw.bios === null || raw.bios === undefined ? null : asObject<Record<string, unknown>>(raw.bios, {});
    const bios: WindowsBiosDetails | null = biosRaw ? {
      manufacturer: textOrNull(biosRaw.manufacturer),
      version: textOrNull(biosRaw.version),
      releaseDate: textOrNull(biosRaw.releaseDate),
    } : null;
    const licensing: WindowsLicenseInfo[] = (Array.isArray(raw.licensing) ? raw.licensing : []).slice(0, 20).map((item) => {
      const entry = asObject<Record<string, unknown>>(item, {});
      return { name: String(entry.name ?? ""), description: textOrNull(entry.description), licenseStatus: textOrNull(entry.licenseStatus) };
    }).filter((entry) => entry.name.length > 0);
    const physicalDisks: WindowsPhysicalDiskInfo[] = (Array.isArray(raw.physicalDisks) ? raw.physicalDisks : []).slice(0, 50).map((item) => {
      const entry = asObject<Record<string, unknown>>(item, {});
      return {
        index: Number.isFinite(Number(entry.index)) ? Number(entry.index) : 0,
        friendlyName: String(entry.friendlyName ?? ""),
        mediaType: textOrNull(entry.mediaType),
        sizeBytes: typeof entry.sizeBytes === "number" ? entry.sizeBytes : null,
        healthStatus: textOrNull(entry.healthStatus),
      };
    });
    return { supported: raw.supported !== false, os, hardware, bios, licensing, physicalDisks };
  }

  async getIisInventory(server: ServerRecord, credentials: ServerCredentials): Promise<IisInventory> {
    const raw = asObject<Record<string, unknown>>(await this.run(server, credentials, "iisInventory"), {});
    const sitesRaw = Array.isArray(raw.sites) ? raw.sites : [];
    const poolsRaw = Array.isArray(raw.appPools) ? raw.appPools : [];
    const applicationsRaw = Array.isArray(raw.applications) ? raw.applications : [];
    const virtualDirectoriesRaw = Array.isArray(raw.virtualDirectories) ? raw.virtualDirectories : [];
    const optionalText = (value: unknown): string | null => textOrNull(value);
    const sites: IisSiteInfo[] = sitesRaw.slice(0, 100).map((item) => {
      const site = asObject<Record<string, unknown>>(item, {});
      const bindingsRaw = Array.isArray(site.bindings) ? site.bindings : [];
      return {
        name: String(site.name ?? ""),
        state: String(site.state ?? "unknown").toLowerCase(),
        physicalPath: optionalText(site.physicalPath),
        logDirectory: optionalText(site.logDirectory),
        bindings: bindingsRaw.slice(0, 50).map((bindingItem) => {
          const binding = asObject<Record<string, unknown>>(bindingItem, {});
          const certificateThumbprint = binding.certificateThumbprint === null || binding.certificateThumbprint === undefined || binding.certificateThumbprint === ""
            ? null
            : String(binding.certificateThumbprint).replace(/[\s:]/g, "").toUpperCase().slice(0, 64);
          return {
            protocol: String(binding.protocol ?? ""),
            bindingInformation: String(binding.bindingInformation ?? ""),
            certificateThumbprint,
            sslFlags: binding.sslFlags === null || binding.sslFlags === undefined || binding.sslFlags === "" ? null : String(binding.sslFlags).slice(0, 32),
          };
        }),
      };
    }).filter((site) => site.name.length > 0);
    const appPools: IisAppPoolInfo[] = poolsRaw.slice(0, 100).map((item) => {
      const pool = asObject<Record<string, unknown>>(item, {});
      return {
        name: String(pool.name ?? ""),
        state: String(pool.state ?? "unknown").toLowerCase(),
        managedRuntimeVersion: pool.managedRuntimeVersion === null || pool.managedRuntimeVersion === undefined || pool.managedRuntimeVersion === "" ? null : String(pool.managedRuntimeVersion),
      };
    }).filter((pool) => pool.name.length > 0);
    const applications: IisApplicationInfo[] = applicationsRaw.slice(0, 200).map((item) => {
      const application = asObject<Record<string, unknown>>(item, {});
      return {
        siteName: String(application.siteName ?? ""),
        path: String(application.path ?? ""),
        applicationPool: optionalText(application.applicationPool),
        physicalPath: optionalText(application.physicalPath),
        enabledProtocols: optionalText(application.enabledProtocols),
      };
    }).filter((application) => application.siteName.length > 0 && application.path.length > 0);
    const virtualDirectories: IisVirtualDirectoryInfo[] = virtualDirectoriesRaw.slice(0, 200).map((item) => {
      const virtualDirectory = asObject<Record<string, unknown>>(item, {});
      return {
        siteName: String(virtualDirectory.siteName ?? ""),
        path: String(virtualDirectory.path ?? ""),
        physicalPath: optionalText(virtualDirectory.physicalPath),
        applicationPool: optionalText(virtualDirectory.applicationPool),
      };
    }).filter((virtualDirectory) => virtualDirectory.siteName.length > 0 && virtualDirectory.path.length > 0);
    return { supported: raw.supported !== false, sites, appPools, applications, virtualDirectories };
  }

  async getWindowsFeatures(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsFeaturesInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsFeatures"), {});
    const source = result.source === "windows_feature" || result.source === "optional_feature" ? result.source : null;
    const features = (Array.isArray(result.features) ? result.features : []).slice(0, 200).map((item) => {
      const feature = asObject<Record<string, unknown>>(item, {});
      return {
        name: String(feature.name ?? "").slice(0, 200),
        displayName: String(feature.displayName ?? feature.name ?? "").slice(0, 200),
        state: String(feature.state ?? "Unknown").slice(0, 64),
      };
    }).filter((feature) => feature.name.length > 0);
    return { supported: asBool(result.supported), source, features };
  }

  async getWindowsVolumes(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsVolumesInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsVolumes"), {});
    const toNumber = (value: unknown): number | null => {
      const numeric = Number(value);
      return Number.isFinite(numeric) ? numeric : null;
    };
    const toText = (value: unknown): string | null => textOrNull(value, 128);
    const volumes = (Array.isArray(result.volumes) ? result.volumes : []).slice(0, 50).map((item) => {
      const volume = asObject<Record<string, unknown>>(item, {});
      const sizeBytes = toNumber(volume.sizeBytes);
      const freeBytes = toNumber(volume.freeBytes);
      const usedPercent = sizeBytes !== null && freeBytes !== null && sizeBytes > 0
        ? Math.round(((sizeBytes - Math.max(0, freeBytes)) / sizeBytes) * 1000) / 10
        : null;
      const encrypted = toNumber(volume.encryptedPercent);
      return {
        driveLetter: String(volume.driveLetter ?? "").replace(/:$/, "").slice(0, 1).toUpperCase(),
        label: toText(volume.label),
        fileSystem: toText(volume.fileSystem),
        healthStatus: toText(volume.healthStatus),
        sizeBytes,
        freeBytes,
        usedPercent,
        bitLockerStatus: toText(volume.bitLockerStatus),
        bitLockerProtectionStatus: toText(volume.bitLockerProtectionStatus),
        encryptedPercent: encrypted !== null && encrypted >= 0 && encrypted <= 100 ? Math.round(encrypted) : null,
      };
    }).filter((volume) => volume.driveLetter.length > 0);
    return {
      supported: asBool(result.supported),
      bitLockerAvailable: asBool(result.bitLockerAvailable),
      volumes,
    };
  }

  async getWindowsHotfixes(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsHotfixesInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsHotfixes"), {});
    const toText = (value: unknown): string | null => textOrNull(value, 200);
    const hotfixes = (Array.isArray(result.hotfixes) ? result.hotfixes : []).slice(0, 100).map((item) => {
      const hotfix = asObject<Record<string, unknown>>(item, {});
      return {
        hotfixId: String(hotfix.hotfixId ?? "").slice(0, 100),
        description: toText(hotfix.description),
        caption: toText(hotfix.caption),
        installedBy: toText(hotfix.installedBy),
        installedOn: toText(hotfix.installedOn),
      };
    }).filter((hotfix) => hotfix.hotfixId.length > 0);
    return {
      supported: asBool(result.supported),
      hotfixes,
    };
  }

  async getWindowsFirewallPolicy(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsFirewallPolicy> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsFirewallPolicy"), {});
    const toText = (value: unknown): string | null => textOrNull(value, 200);
    const toBool = (value: unknown): boolean | null => asBool(value)
      ? true
      : value === false || String(value).toLowerCase() === "false"
        ? false
        : null;
    const profiles = (Array.isArray(result.profiles) ? result.profiles : []).slice(0, 10).map((item) => {
      const profile = asObject<Record<string, unknown>>(item, {});
      const logMaxSize = Number(profile.logMaxSizeKilobytes);
      return {
        name: String(profile.name ?? "").slice(0, 64),
        enabled: asBool(profile.enabled),
        defaultInboundAction: toText(profile.defaultInboundAction),
        defaultOutboundAction: toText(profile.defaultOutboundAction),
        logBlocked: toBool(profile.logBlocked),
        logAllowed: toBool(profile.logAllowed),
        logFileName: toText(profile.logFileName),
        logMaxSizeKilobytes: Number.isFinite(logMaxSize) && logMaxSize >= 0 ? Math.round(logMaxSize) : null,
      };
    }).filter((profile) => profile.name.length > 0);
    const rules = (Array.isArray(result.rules) ? result.rules : []).slice(0, 500).map((item) => {
      const rule = asObject<Record<string, unknown>>(item, {});
      return {
        name: String(rule.name ?? "").slice(0, 200),
        displayName: String(rule.displayName ?? rule.name ?? "").slice(0, 200),
        enabled: asBool(rule.enabled),
        direction: toText(rule.direction),
        action: toText(rule.action),
        profile: toText(rule.profile),
        description: toText(rule.description),
      };
    }).filter((rule) => rule.name.length > 0);
    return {
      supported: asBool(result.supported),
      profiles,
      rules,
      truncated: asBool(result.truncated),
    };
  }

  private validateFirewallProfile(profile: string): asserts profile is WindowsFirewallProfileName {
    if (profile !== "domain" && profile !== "private" && profile !== "public") throw new Error("El perfil de firewall no es válido");
  }

  private normalizeFirewallProfileState(profile: WindowsFirewallProfileName, result: Record<string, unknown>): WindowsFirewallProfileState {
    const action = (value: unknown, fallback: "allow" | "block"): "allow" | "block" => {
      const text = String(value ?? "").toLowerCase();
      return text === "allow" || text === "block" ? text : fallback;
    };
    const readBool = (value: unknown): boolean => asBool(value);
    const maxKb = Number(result.logMaxSizeKilobytes);
    return {
      profile,
      enabled: readBool(result.enabled),
      defaultInboundAction: action(result.defaultInboundAction, "block"),
      defaultOutboundAction: action(result.defaultOutboundAction, "allow"),
      logBlocked: readBool(result.logBlocked),
      logAllowed: readBool(result.logAllowed),
      logFileName: result.logFileName === null || result.logFileName === undefined || result.logFileName === ""
        ? null
        : String(result.logFileName).slice(0, 300),
      logMaxSizeKilobytes: Number.isFinite(maxKb) && maxKb >= 0 ? Math.round(maxKb) : null,
    };
  }

  async listWindowsFirewallProfiles(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsFirewallProfileState[]> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsFirewallProfiles"), {});
    const profiles: WindowsFirewallProfileState[] = [];
    for (const item of (Array.isArray(result.profiles) ? result.profiles : []).slice(0, 10)) {
      const entry = asObject<Record<string, unknown>>(item, {});
      const name = String(entry.profile ?? entry.name ?? "").toLowerCase();
      if (name !== "domain" && name !== "private" && name !== "public") continue;
      profiles.push(this.normalizeFirewallProfileState(name, entry));
    }
    return profiles;
  }

  async getWindowsFirewallProfileState(server: ServerRecord, credentials: ServerCredentials, profile: WindowsFirewallProfileName): Promise<WindowsFirewallProfileState> {
    this.validateFirewallProfile(profile);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsFirewallProfileState", { profile }), {});
    return this.normalizeFirewallProfileState(profile, result);
  }

  async setWindowsFirewallProfileEnabled(server: ServerRecord, credentials: ServerCredentials, profile: WindowsFirewallProfileName, enabled: boolean): Promise<WindowsFirewallProfileState> {
    this.validateFirewallProfile(profile);
    if (typeof enabled !== "boolean") throw new Error("El estado del perfil de firewall no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsFirewallProfileEnabled", { profile, enabled }), {});
    return this.normalizeFirewallProfileState(profile, result);
  }

  async setWindowsFirewallProfileDefaults(
    server: ServerRecord,
    credentials: ServerCredentials,
    profile: WindowsFirewallProfileName,
    defaults: { defaultInboundAction: "allow" | "block"; defaultOutboundAction: "allow" | "block" },
  ): Promise<WindowsFirewallProfileState> {
    this.validateFirewallProfile(profile);
    if (defaults.defaultInboundAction !== "allow" && defaults.defaultInboundAction !== "block") throw new Error("La acción entrante del perfil de firewall no es válida");
    if (defaults.defaultOutboundAction !== "allow" && defaults.defaultOutboundAction !== "block") throw new Error("La acción saliente del perfil de firewall no es válida");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsFirewallProfileDefaults", {
      profile,
      defaultInboundAction: defaults.defaultInboundAction,
      defaultOutboundAction: defaults.defaultOutboundAction,
    }), {});
    return this.normalizeFirewallProfileState(profile, result);
  }

  async setWindowsFirewallProfileLogging(
    server: ServerRecord,
    credentials: ServerCredentials,
    profile: WindowsFirewallProfileName,
    logging: { logBlocked: boolean; logAllowed: boolean; logMaxSizeKilobytes: number },
  ): Promise<WindowsFirewallProfileState> {
    this.validateFirewallProfile(profile);
    if (typeof logging.logBlocked !== "boolean" || typeof logging.logAllowed !== "boolean") throw new Error("La configuración de logging del perfil de firewall no es válida");
    if (!Number.isInteger(logging.logMaxSizeKilobytes) || logging.logMaxSizeKilobytes < 1 || logging.logMaxSizeKilobytes > 32767) {
      throw new Error("El tamaño del log de firewall debe estar entre 1 y 32767 KB");
    }
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsFirewallProfileLogging", {
      profile,
      logBlocked: logging.logBlocked,
      logAllowed: logging.logAllowed,
      logMaxSizeKilobytes: logging.logMaxSizeKilobytes,
    }), {});
    return this.normalizeFirewallProfileState(profile, result);
  }

  private validateNetworkInterfaceIndex(interfaceIndex: number): void {
    if (!Number.isInteger(interfaceIndex) || interfaceIndex < 1 || interfaceIndex > 9999) {
      throw new Error("El índice de interfaz de red no es válido");
    }
  }

  private normalizeNetworkProfileCategory(value: unknown): WindowsNetworkProfileCategory {
    const text = String(value ?? "").toLowerCase();
    if (text === "domain" || text === "domainauthenticated") return "domain";
    if (text === "private") return "private";
    if (text === "public") return "public";
    return "unknown";
  }

  private normalizeNetworkProfileState(result: Record<string, unknown>, interfaceIndex: number): WindowsNetworkProfileState {
    const index = Number(result.interfaceIndex);
    return {
      interfaceIndex: Number.isInteger(index) && index > 0 ? index : interfaceIndex,
      name: String(result.name ?? "").slice(0, 200),
      interfaceAlias: String(result.interfaceAlias ?? "").slice(0, 200),
      networkCategory: this.normalizeNetworkProfileCategory(result.networkCategory),
    };
  }

  private normalizeWindowsCertificateThumbprint(thumbprint: string): string {
    const normalized = String(thumbprint ?? "").replace(/[\s:]/g, "").toUpperCase();
    if (!/^[0-9A-F]{40}$/.test(normalized)) throw new Error("La huella del certificado no es válida");
    return normalized;
  }

  private normalizeWindowsCertificateState(result: Record<string, unknown>, thumbprint: string): WindowsCertificateState {
    const exists = asBool(result.exists);
    return {
      store: "my",
      thumbprint: String(result.thumbprint ?? thumbprint).replace(/[\s:]/g, "").toUpperCase(),
      exists,
      subject: exists && result.subject !== null && result.subject !== undefined && result.subject !== "" ? String(result.subject).slice(0, 500) : null,
      notAfter: exists && result.notAfter !== null && result.notAfter !== undefined && result.notAfter !== "" ? String(result.notAfter).slice(0, 64) : null,
      hasPrivateKey: exists && (asBool(result.hasPrivateKey)),
    };
  }

  async getLinuxSshConfig(): Promise<LinuxSshConfigInventory> {
    return { supported: false, effective: {}, hostKeyFingerprints: [] };
  }

  async getLinuxWebInventory(): Promise<LinuxWebInventory> {
    return { supported: false, services: [], sites: [] };
  }

  async getLinuxQuotaInventory(): Promise<LinuxQuotaInventory> {
    return { supported: false, filesystems: [], users: [], groups: [] };
  }

  async getLinuxSharesInventory(): Promise<LinuxSharesInventory> {
    return { supported: false, samba: { available: false, active: false, shares: [] }, nfs: { available: false, exports: [] } };
  }

  async getLinuxTlsInventory(): Promise<LinuxTlsInventory> {
    return { supported: false, certificates: [], listeners: [] };
  }

  async getLinuxAppsInventory(): Promise<LinuxAppsInventory> {
    return { supported: false, services: ["php-fpm", "postgresql", "mysql", "mariadb", "redis-server"].map((service) => ({ service: service as "php-fpm", installed: false, unit: null, active: false, version: null })) };
  }

  async getLinuxHardeningInventory(): Promise<LinuxHardeningInventory> {
    return {
      supported: false,
      uidZeroUsers: [],
      sudoersFiles: [],
      ssh: { permitRootLogin: null, passwordAuthentication: null, pubkeyAuthentication: null, x11Forwarding: null, maxAuthTries: null, permitEmptyPasswords: null },
      suidFiles: [],
      pamServices: [],
      loginDefs: { umask: null, passMaxDays: null, passMinDays: null, passWarnAge: null, encryptMethod: null },
      fileModes: [],
      securityServices: { fail2ban: false, auditd: false, apparmor: false, selinux: false, ufw: false },
    };
  }

  async getLinuxBackupInventory(): Promise<LinuxBackupInventory> {
    return { supported: false, available: false, directory: "/var/backups/infraops", backups: [] };
  }

  async getLinuxRepositoriesInventory(): Promise<LinuxRepositoriesInventory> {
    return { supported: false, manager: null, repositories: [] };
  }

  async getLinuxLogInventory(): Promise<LinuxLogInventory> {
    return { supported: false, journald: { available: false, active: false, diskUsage: null, storage: null, systemMaxUse: null, maxRetention: null }, rsyslog: { available: false, active: false, configPresent: false }, files: [] };
  }

  async getLinuxNetworkInventory(): Promise<LinuxNetworkInventory> {
    return { supported: false, links: [], addresses: [], routes: [], dns: { servers: [], search: [] }, providers: { netplan: false, networkManager: false, networkd: false, ifupdown: false } };
  }

  async getLinuxStorageInventory(): Promise<LinuxStorageInventory> {
    return { supported: false, mounts: [], fstab: [], lvm: { available: false, pvs: [], vgs: [], lvs: [] } };
  }

  async getLinuxSecurityInventory(): Promise<LinuxSecurityInventory> {
    return {
      supported: false,
      selinux: { available: false, mode: null, policy: null, booleans: [] },
      apparmor: { available: false, enabled: false, manageable: false, profiles: [] },
    };
  }

  async getLinuxSystemInventory(): Promise<LinuxSystemInventory> {
    return {
      supported: false,
      system: { hostname: null, osId: null, osVersion: null, osPretty: null, kernel: null, architecture: null, virtualization: null, bootTime: null, uptime: null, timezone: null, locale: null, packageManagers: [], initSystem: null },
      resources: { cpuModel: null, cpuCount: null, loadAverage: null, memoryTotalKb: null, memoryAvailableKb: null, swapTotalKb: null, swapFreeKb: null },
      systemd: { failedUnits: [], timers: [], sockets: [] },
      storage: { blockDevices: [], lvm: { pvs: [], vgs: [], lvs: [] }, raid: [], smartAvailable: false, inodes: [] },
      network: { links: [], defaultRoute: null, firewallBackends: [] },
      security: { selinux: { available: false, mode: null }, apparmor: { available: false, enabled: null }, uidZeroUsers: [], sudoGroupMembers: [], activeSessions: [], lastLogins: [] },
      packages: { kernelPackages: [] },
      containers: [],
    };
  }

  async getWindowsCertificates(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsCertificatesInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsCertificates"), {});
    const toText = (value: unknown, maxLength = 300): string | null => textOrNull(value, maxLength);
    const toNumber = (value: unknown): number | null => {
      if (value === null || value === undefined || value === "") return null;
      const numeric = Number(value);
      return Number.isFinite(numeric) ? Math.round(numeric) : null;
    };
    const certificates: WindowsCertificateInfo[] = (Array.isArray(result.certificates) ? result.certificates : []).slice(0, 200).map((item) => {
      const cert = asObject<Record<string, unknown>>(item, {});
      return {
        store: String(cert.store ?? "").slice(0, 64),
        thumbprint: String(cert.thumbprint ?? "").replace(/[\s:]/g, "").toUpperCase().slice(0, 64),
        subject: String(cert.subject ?? "").slice(0, 500),
        issuer: toText(cert.issuer, 500),
        serialNumber: toText(cert.serialNumber, 128),
        notBefore: toText(cert.notBefore, 64),
        notAfter: toText(cert.notAfter, 64),
        daysRemaining: toNumber(cert.daysRemaining),
        hasPrivateKey: asBool(cert.hasPrivateKey),
        friendlyName: toText(cert.friendlyName, 200),
      };
    }).filter((cert) => cert.store.length > 0 && cert.thumbprint.length > 0);
    return {
      supported: asBool(result.supported),
      certificates,
    };
  }

  async getWindowsCertificateState(server: ServerRecord, credentials: ServerCredentials, thumbprint: string): Promise<WindowsCertificateState> {
    const normalized = this.normalizeWindowsCertificateThumbprint(thumbprint);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsCertificateState", { thumbprint: normalized }), {});
    return this.normalizeWindowsCertificateState(result, normalized);
  }

  async importWindowsCertificate(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { thumbprint: string; pfxBase64: string; password: string },
  ): Promise<WindowsCertificateState> {
    const normalized = this.normalizeWindowsCertificateThumbprint(input.thumbprint);
    if (typeof input.pfxBase64 !== "string" || input.pfxBase64.length < 100 || input.pfxBase64.length > 200_000 || !/^[A-Za-z0-9+/=\s]+$/.test(input.pfxBase64)) {
      throw new Error("El contenido PFX en base64 no es válido");
    }
    if (typeof input.password !== "string" || input.password.length < 1 || input.password.length > 128 || /[\u0000-\u001f\u007f]/.test(input.password)) {
      throw new Error("La contraseña del PFX no es válida");
    }
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "importWindowsCertificate", {
      thumbprint: normalized,
      pfxBase64: input.pfxBase64,
      password: input.password,
    }), {});
    const state = this.normalizeWindowsCertificateState(result, normalized);
    if (!state.exists || state.thumbprint !== normalized) throw new Error("Windows no confirmó la importación del certificado");
    return state;
  }

  async removeWindowsCertificate(server: ServerRecord, credentials: ServerCredentials, thumbprint: string): Promise<WindowsCertificateState> {
    const normalized = this.normalizeWindowsCertificateThumbprint(thumbprint);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "removeWindowsCertificate", { thumbprint: normalized }), {});
    const state = this.normalizeWindowsCertificateState(result, normalized);
    if (state.exists) throw new Error("Windows no confirmó la eliminación del certificado");
    return state;
  }

  async getWindowsDisksInventory(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsDisksInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsDisks"), {});
    const toText = (value: unknown, maxLength = 200): string | null => textOrNull(value, maxLength);
    const toNumber = (value: unknown): number | null => {
      if (value === null || value === undefined || value === "") return null;
      const numeric = Number(value);
      return Number.isFinite(numeric) ? Math.round(numeric) : null;
    };
    const disks: WindowsStorageDiskInfo[] = (Array.isArray(result.disks) ? result.disks : []).slice(0, 50).map((item) => {
      const disk = asObject<Record<string, unknown>>(item, {});
      return {
        number: toNumber(disk.number) ?? 0,
        friendlyName: String(disk.friendlyName ?? "").slice(0, 200),
        serialNumber: toText(disk.serialNumber, 200),
        mediaType: toText(disk.mediaType, 64),
        busType: toText(disk.busType, 64),
        sizeBytes: toNumber(disk.sizeBytes),
        healthStatus: toText(disk.healthStatus, 64),
        operationalStatus: toText(disk.operationalStatus, 200),
        usage: toText(disk.usage, 64),
        firmwareVersion: toText(disk.firmwareVersion, 100),
        temperatureCelsius: toNumber(disk.temperatureCelsius),
        wearPercent: toNumber(disk.wearPercent),
        powerOnHours: toNumber(disk.powerOnHours),
        readErrorsTotal: toNumber(disk.readErrorsTotal),
        writeErrorsTotal: toNumber(disk.writeErrorsTotal),
      };
    }).filter((disk) => disk.friendlyName.length > 0);
    return {
      supported: asBool(result.supported),
      smartAvailable: asBool(result.smartAvailable),
      disks,
    };
  }

  async getWindowsDiskQuotasInventory(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsDiskQuotasInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsDiskQuotas"), {});
    const toText = (value: unknown, maxLength = 300): string | null => textOrNull(value, maxLength);
    const toNumber = (value: unknown): number | null => {
      if (value === null || value === undefined || value === "") return null;
      const numeric = Number(value);
      return Number.isFinite(numeric) && numeric >= 0 ? Math.round(numeric) : null;
    };
    const quotas: WindowsDiskQuotaEntry[] = (Array.isArray(result.quotas) ? result.quotas : []).slice(0, 200).map((item) => {
      const quota = asObject<Record<string, unknown>>(item, {});
      return {
        volume: toText(quota.volume),
        user: toText(quota.user),
        usedBytes: toNumber(quota.usedBytes),
        limitBytes: toNumber(quota.limitBytes),
        warningLimitBytes: toNumber(quota.warningLimitBytes),
        status: toText(quota.status, 64),
      };
    });
    return {
      supported: asBool(result.supported),
      quotasAvailable: asBool(result.quotasAvailable),
      quotas,
    };
  }

  private normalizeWindowsDriveLetter(driveLetter: string): string {
    const normalized = String(driveLetter ?? "").trim().replace(/:$/, "").toUpperCase();
    if (!/^[A-Z]$/.test(normalized)) throw new Error("La letra de volumen no es válida");
    return normalized;
  }

  private normalizeWindowsVolumeExtendState(result: Record<string, unknown>, driveLetter: string): WindowsVolumeExtendState {
    const toNumber = (value: unknown): number | null => {
      if (value === null || value === undefined || value === "") return null;
      const numeric = Number(value);
      return Number.isFinite(numeric) && numeric >= 0 ? Math.round(numeric) : null;
    };
    const exists = asBool(result.exists);
    return {
      driveLetter: this.normalizeWindowsDriveLetter(String(result.driveLetter ?? driveLetter)),
      exists,
      sizeBytes: exists ? toNumber(result.sizeBytes) : null,
      maxSupportedBytes: exists ? toNumber(result.maxSupportedBytes) : null,
      fileSystem: exists && result.fileSystem !== null && result.fileSystem !== undefined && result.fileSystem !== ""
        ? String(result.fileSystem).slice(0, 32)
        : null,
      partitionNumber: exists ? toNumber(result.partitionNumber) : null,
    };
  }

  async getWindowsVolumeExtendState(server: ServerRecord, credentials: ServerCredentials, driveLetter: string): Promise<WindowsVolumeExtendState> {
    const letter = this.normalizeWindowsDriveLetter(driveLetter);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsVolumeExtendState", { driveLetter: letter }), {});
    return this.normalizeWindowsVolumeExtendState(result, letter);
  }

  async extendWindowsVolume(server: ServerRecord, credentials: ServerCredentials, driveLetter: string, sizeBytes: number): Promise<WindowsVolumeExtendState> {
    const letter = this.normalizeWindowsDriveLetter(driveLetter);
    if (!Number.isSafeInteger(sizeBytes) || sizeBytes <= 0) throw new Error("El tamaño de volumen no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "extendWindowsVolume", { driveLetter: letter, sizeBytes }), {});
    return this.normalizeWindowsVolumeExtendState(result, letter);
  }

  private optionalInteger(value: unknown): number | null {
    if (value === null || value === undefined || value === "") return null;
    const numeric = Number(value);
    return Number.isFinite(numeric) && numeric >= 0 ? Math.round(numeric) : null;
  }

  private normalizeWindowsVolumeCreationState(result: Record<string, unknown>, diskNumber: number, driveLetter: string): WindowsVolumeCreationState {
    const volumeExists = asBool(result.volumeExists);
    const diskExists = asBool(result.diskExists);
    return {
      driveLetter: this.normalizeWindowsDriveLetter(String(result.driveLetter ?? driveLetter)),
      volumeExists,
      volumeSizeBytes: volumeExists ? this.optionalInteger(result.volumeSizeBytes) : null,
      fileSystem: volumeExists && result.fileSystem !== null && result.fileSystem !== undefined && result.fileSystem !== ""
        ? String(result.fileSystem).slice(0, 32)
        : null,
      diskNumber: this.optionalInteger(result.diskNumber) ?? diskNumber,
      diskExists,
      diskSizeBytes: diskExists ? this.optionalInteger(result.diskSizeBytes) : null,
      diskAllocatedBytes: diskExists ? this.optionalInteger(result.diskAllocatedBytes) : null,
      diskFreeBytes: diskExists ? this.optionalInteger(result.diskFreeBytes) : null,
      partitionStyle: diskExists && result.partitionStyle !== null && result.partitionStyle !== undefined && result.partitionStyle !== ""
        ? String(result.partitionStyle).slice(0, 32)
        : null,
    };
  }

  async getWindowsVolumeCreationState(server: ServerRecord, credentials: ServerCredentials, diskNumber: number, driveLetter: string): Promise<WindowsVolumeCreationState> {
    if (!Number.isInteger(diskNumber) || diskNumber < 0 || diskNumber > 999) throw new Error("El número de disco no es válido");
    const letter = this.normalizeWindowsDriveLetter(driveLetter);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsVolumeCreationState", { diskNumber, driveLetter: letter }), {});
    return this.normalizeWindowsVolumeCreationState(result, diskNumber, letter);
  }

  async createWindowsVolume(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { diskNumber: number; driveLetter: string; sizeBytes: number; fileSystem: "NTFS" | "ReFS" },
  ): Promise<WindowsVolumeCreationState> {
    if (!Number.isInteger(input.diskNumber) || input.diskNumber < 0 || input.diskNumber > 999) throw new Error("El número de disco no es válido");
    const letter = this.normalizeWindowsDriveLetter(input.driveLetter);
    if (!Number.isSafeInteger(input.sizeBytes) || input.sizeBytes <= 0) throw new Error("El tamaño de volumen no es válido");
    if (input.fileSystem !== "NTFS" && input.fileSystem !== "ReFS") throw new Error("El sistema de archivos no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "createWindowsVolume", {
      diskNumber: input.diskNumber,
      driveLetter: letter,
      sizeBytes: input.sizeBytes,
      fileSystem: input.fileSystem,
    }), {});
    return this.normalizeWindowsVolumeCreationState(result, input.diskNumber, letter);
  }

  private normalizeWindowsRestorePointState(result: Record<string, unknown>, description: string): WindowsRestorePointState {
    const exists = asBool(result.exists);
    return {
      supported: asBool(result.supported),
      description: String(result.description ?? description),
      exists,
      sequenceNumber: exists ? this.optionalInteger(result.sequenceNumber) : null,
      createdAt: exists && result.createdAt !== null && result.createdAt !== undefined && result.createdAt !== "" ? String(result.createdAt) : null,
    };
  }

  async getWindowsRestorePointState(server: ServerRecord, credentials: ServerCredentials, description: string): Promise<WindowsRestorePointState> {
    if (!description || description.length < 3 || description.length > 100 || /[\u0000-\u001f\u007f]/.test(description)) throw new Error("La descripción del punto de restauración no es válida");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsRestorePointState", { description }), {});
    return this.normalizeWindowsRestorePointState(result, description);
  }

  async createWindowsRestorePoint(server: ServerRecord, credentials: ServerCredentials, description: string): Promise<WindowsRestorePointState> {
    if (!description || description.length < 3 || description.length > 100 || /[\u0000-\u001f\u007f]/.test(description)) throw new Error("La descripción del punto de restauración no es válida");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "createWindowsRestorePoint", { description }), {});
    return this.normalizeWindowsRestorePointState(result, description);
  }

  async runApprovedPowerShell(server: ServerRecord, credentials: ServerCredentials, request: ApprovedPowerShellRequest): Promise<ApprovedPowerShellResult> {
    const approved = getApprovedPowerShellScript(request.scriptId);
    if (!approved) throw new Error("Script aprobado no encontrado");
    const hash = createHash("sha256").update(request.script).digest("hex");
    if (hash !== request.scriptHash || hash !== approved.scriptHash || request.script !== approved.script) {
      throw new Error("El script aprobado no coincide con su firma");
    }
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "approvedPowerShell", {
      scriptId: approved.id,
      script: approved.script,
      params: request.params,
    }), {});
    return { scriptId: String(result.scriptId ?? approved.id), result: result.result ?? null };
  }

  async getWindowsLocalUsers(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsLocalUsersInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsLocalUsers"), {});
    const toText = (value: unknown, maxLength = 300): string | null => textOrNull(value, maxLength);
    const toDateText = (value: unknown): string | null => {
      const text = toText(value, 64);
      if (!text) return null;
      const parsed = new Date(text);
      return Number.isNaN(parsed.getTime()) ? text : parsed.toISOString();
    };
    const users: WindowsLocalUserInfo[] = (Array.isArray(result.users) ? result.users : []).slice(0, 200).map((item) => {
      const user = asObject<Record<string, unknown>>(item, {});
      return {
        name: String(user.name ?? "").slice(0, 64),
        sid: toText(user.sid, 128),
        enabled: asBool(user.enabled),
        description: toText(user.description, 300),
        lastLogon: toDateText(user.lastLogon),
        passwordExpires: toDateText(user.passwordExpires),
      };
    }).filter((user) => user.name.length > 0);
    const groups: WindowsLocalGroupInfo[] = (Array.isArray(result.groups) ? result.groups : []).slice(0, 50).map((item) => {
      const group = asObject<Record<string, unknown>>(item, {});
      return {
        name: String(group.name ?? "").slice(0, 64),
        sid: toText(group.sid, 128),
        description: toText(group.description, 300),
        members: (Array.isArray(group.members) ? group.members : []).slice(0, 25).map((member) => String(member).slice(0, 200)).filter((member) => member.length > 0),
      };
    }).filter((group) => group.name.length > 0);
    return {
      supported: asBool(result.supported),
      users,
      groups,
    };
  }

  async getWindowsNetworkProfiles(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsNetworkProfilesInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsNetworkProfiles"), {});
    const profiles: WindowsNetworkProfileInfo[] = (Array.isArray(result.profiles) ? result.profiles : []).slice(0, 50).map((item) => {
      const entry = asObject<Record<string, unknown>>(item, {});
      const state = this.normalizeNetworkProfileState(entry, 0);
      const toText = (value: unknown): string | null => textOrNull(value, 64);
      return {
        interfaceIndex: state.interfaceIndex,
        name: state.name,
        interfaceAlias: state.interfaceAlias,
        networkCategory: state.networkCategory,
        ipv4Connectivity: toText(entry.ipv4Connectivity),
        ipv6Connectivity: toText(entry.ipv6Connectivity),
      };
    }).filter((profile) => profile.interfaceIndex > 0 && profile.name.length > 0);
    return {
      supported: asBool(result.supported),
      profiles,
    };
  }

  async getWindowsNetworkProfileState(server: ServerRecord, credentials: ServerCredentials, interfaceIndex: number): Promise<WindowsNetworkProfileState> {
    this.validateNetworkInterfaceIndex(interfaceIndex);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsNetworkProfileState", { interfaceIndex }), {});
    return this.normalizeNetworkProfileState(result, interfaceIndex);
  }

  async setWindowsNetworkProfileCategory(server: ServerRecord, credentials: ServerCredentials, interfaceIndex: number, category: "private" | "public"): Promise<WindowsNetworkProfileState> {
    this.validateNetworkInterfaceIndex(interfaceIndex);
    if (category !== "private" && category !== "public") throw new Error("La categoría del perfil de red no es válida");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsNetworkProfileCategory", { interfaceIndex, category }), {});
    return this.normalizeNetworkProfileState(result, interfaceIndex);
  }

  async getWindowsVssInventory(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsVssInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsVss"), {});
    const toNumber = (value: unknown): number | null => {
      if (value === null || value === undefined || value === "") return null;
      const numeric = Number(value);
      return Number.isFinite(numeric) && numeric >= 0 ? Math.round(numeric) : null;
    };
    const toText = (value: unknown): string | null => textOrNull(value, 300);
    const shadowCopies = (Array.isArray(result.shadowCopies) ? result.shadowCopies : []).slice(0, 50).map((item) => {
      const copy = asObject<Record<string, unknown>>(item, {});
      return {
        id: String(copy.id ?? "").slice(0, 200),
        volume: toText(copy.volume),
        deviceObject: toText(copy.deviceObject),
        installedAt: toText(copy.installedAt),
      };
    }).filter((copy) => copy.id.length > 0);
    const shadowStorage = (Array.isArray(result.shadowStorage) ? result.shadowStorage : []).slice(0, 50).map((item) => {
      const storage = asObject<Record<string, unknown>>(item, {});
      return {
        volume: toText(storage.volume),
        diffVolume: toText(storage.diffVolume),
        usedBytes: toNumber(storage.usedBytes),
        allocatedBytes: toNumber(storage.allocatedBytes),
        maxBytes: toNumber(storage.maxBytes),
      };
    });
    return {
      supported: asBool(result.supported),
      vssAvailable: asBool(result.vssAvailable),
      shadowCopies,
      shadowStorage,
    };
  }

  async getWindowsSessions(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsSessionsInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsSessions"), {});
    const toText = (value: unknown): string | null => textOrNull(value, 200);
    const toKind = (value: unknown): WindowsSessionInfo["sessionKind"] => {
      const kind = String(value ?? "").toLowerCase();
      return kind === "interactive" || kind === "rdp" || kind === "cached" ? kind : "other";
    };
    const sessions = (Array.isArray(result.sessions) ? result.sessions : []).slice(0, 100).map((item) => {
      const session = asObject<Record<string, unknown>>(item, {});
      const logonType = Number(session.logonType);
      return {
        logonId: String(session.logonId ?? "").slice(0, 64),
        username: toText(session.username),
        domain: toText(session.domain),
        logonType: Number.isFinite(logonType) ? Math.round(logonType) : null,
        sessionKind: toKind(session.sessionKind),
        startTime: toText(session.startTime),
      };
    }).filter((session) => session.logonId.length > 0);
    return {
      supported: asBool(result.supported),
      sessions,
    };
  }

  private normalizeLocalUserEnabledState(result: Record<string, unknown>, userName: string): LocalUserEnabledState {
    return {
      userName: String(result.userName ?? userName),
      enabled: asBool(result.enabled),
    };
  }

  async getLocalUserEnabledState(server: ServerRecord, credentials: ServerCredentials, userName: string): Promise<LocalUserEnabledState> {
    this.validateWindowsLocalUserName(userName);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "localUserState", { userName }), {});
    return this.normalizeLocalUserEnabledState(result, userName);
  }

  async setLocalUserEnabled(server: ServerRecord, credentials: ServerCredentials, userName: string, enabled: boolean): Promise<LocalUserEnabledState> {
    this.validateWindowsLocalUserName(userName);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setLocalUserEnabled", { userName, enabled }), {});
    return this.normalizeLocalUserEnabledState(result, userName);
  }

  private validateWindowsLocalUserPassword(password: string): void {
    if (typeof password !== "string" || password.length < 12 || password.length > 128 || !/^[\x20-\x7E]+$/.test(password)) {
      throw new Error("La contraseña debe tener entre 12 y 128 caracteres ASCII imprimibles");
    }
  }

  private validateWindowsLocalUserDescription(description: string): void {
    if (typeof description !== "string" || description.length > 48 || /[\u0000-\u001f\u007f]/.test(description)) {
      throw new Error("La descripción del usuario local no es válida");
    }
  }

  private normalizeWindowsLocalUserState(result: Record<string, unknown>, userName: string): WindowsLocalUserState {
    const exists = asBool(result.exists);
    const enabledValue = result.enabled;
    const enabled = asBool(enabledValue)
      ? true
      : enabledValue === false || String(enabledValue).toLowerCase() === "false"
        ? false
        : null;
    const description = result.description === null || result.description === undefined || result.description === ""
      ? null
      : String(result.description).slice(0, 48);
    return {
      userName: String(result.userName ?? userName),
      exists,
      enabled: exists ? enabled : null,
      description: exists ? description : null,
    };
  }

  async getWindowsLocalUserState(server: ServerRecord, credentials: ServerCredentials, userName: string): Promise<WindowsLocalUserState> {
    this.validateWindowsLocalUserName(userName);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsLocalUserState", { userName }), {});
    return this.normalizeWindowsLocalUserState(result, userName);
  }

  async createWindowsLocalUser(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { userName: string; password: string; description: string | null },
  ): Promise<WindowsLocalUserState> {
    this.validateWindowsLocalUserName(input.userName);
    this.validateWindowsLocalUserPassword(input.password);
    if (input.description !== null && input.description !== undefined) this.validateWindowsLocalUserDescription(input.description);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "createWindowsLocalUser", {
      userName: input.userName,
      password: input.password,
      description: input.description ?? null,
    }), {});
    const state = this.normalizeWindowsLocalUserState(result, input.userName);
    if (!state.exists) throw new Error("Windows no confirmó la creación del usuario local");
    return state;
  }

  async setWindowsLocalUserPassword(server: ServerRecord, credentials: ServerCredentials, userName: string, password: string): Promise<WindowsLocalUserState> {
    this.validateWindowsLocalUserName(userName);
    this.validateWindowsLocalUserPassword(password);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsLocalUserPassword", { userName, password }), {});
    const state = this.normalizeWindowsLocalUserState(result, userName);
    if (!state.exists) throw new Error("El usuario local no existe");
    return state;
  }

  async setWindowsLocalUserDescription(server: ServerRecord, credentials: ServerCredentials, userName: string, description: string): Promise<WindowsLocalUserState> {
    this.validateWindowsLocalUserName(userName);
    this.validateWindowsLocalUserDescription(description);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsLocalUserDescription", { userName, description }), {});
    const state = this.normalizeWindowsLocalUserState(result, userName);
    if (!state.exists) throw new Error("El usuario local no existe");
    return state;
  }

  async removeWindowsLocalUser(server: ServerRecord, credentials: ServerCredentials, userName: string): Promise<WindowsLocalUserState> {
    this.validateWindowsLocalUserName(userName);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "removeWindowsLocalUser", { userName }), {});
    const state = this.normalizeWindowsLocalUserState(result, userName);
    if (state.exists) throw new Error("Windows no confirmó la eliminación del usuario local");
    return state;
  }

  private normalizeRdpEnabledState(result: Record<string, unknown>): RdpEnabledState {
    const value = String(result.enabled).toLowerCase();
    return { enabled: result.enabled === true || value === "true" || value === "1" };
  }

  async getRdpEnabledState(server: ServerRecord, credentials: ServerCredentials): Promise<RdpEnabledState> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "rdpState"), {});
    return this.normalizeRdpEnabledState(result);
  }

  async setRdpEnabled(server: ServerRecord, credentials: ServerCredentials, enabled: boolean): Promise<RdpEnabledState> {
    if (typeof enabled !== "boolean") throw new Error("El estado de RDP no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setRdpEnabled", { enabled }), {});
    return this.normalizeRdpEnabledState(result);
  }

  private validateLocalGroupInput(groupSid: string, member: string): void {
    if (!(Object.values(windowsLocalGroupSids) as string[]).includes(groupSid)) throw new Error("Grupo local no permitido");
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(member)) throw new Error("El usuario local no es válido");
  }

  private normalizeLocalGroupMemberState(result: Record<string, unknown>, groupSid: string, member: string): LocalGroupMemberState {
    return {
      groupSid: String(result.groupSid ?? groupSid),
      member: String(result.member ?? member),
      present: asBool(result.present),
    };
  }

  async getLocalGroupMemberState(server: ServerRecord, credentials: ServerCredentials, groupSid: string, member: string): Promise<LocalGroupMemberState> {
    this.validateLocalGroupInput(groupSid, member);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "localGroupMemberState", { groupSid, member }), {});
    return this.normalizeLocalGroupMemberState(result, groupSid, member);
  }

  async setLocalGroupMember(server: ServerRecord, credentials: ServerCredentials, groupSid: string, member: string, present: boolean): Promise<LocalGroupMemberState> {
    this.validateLocalGroupInput(groupSid, member);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setLocalGroupMember", { groupSid, member, present }), {});
    return this.normalizeLocalGroupMemberState(result, groupSid, member);
  }

  async getFirewallRuleState(server: ServerRecord, credentials: ServerCredentials, ruleName: string): Promise<FirewallRuleState> {
    this.validateOperationName(ruleName, "El nombre de la regla de firewall");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "firewallRuleState", { ruleName }), {});
    return {
      name: String(result.name ?? ruleName),
      enabled: asBool(result.enabled),
      profile: result.profile === null || result.profile === undefined ? null : String(result.profile),
      direction: result.direction === null || result.direction === undefined ? null : String(result.direction),
      action: result.action === null || result.action === undefined ? null : String(result.action),
    };
  }

  async setFirewallRuleEnabled(server: ServerRecord, credentials: ServerCredentials, ruleName: string, enabled: boolean): Promise<FirewallRuleState> {
    this.validateOperationName(ruleName, "El nombre de la regla de firewall");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setFirewallRule", { ruleName, enabled }), {});
    return {
      name: String(result.name ?? ruleName),
      enabled: asBool(result.enabled),
      profile: null,
      direction: null,
      action: null,
    };
  }

  private validateTaskPath(taskPath: string): void {
    if (!taskPath || taskPath.length > 260 || !taskPath.startsWith("\\") || !taskPath.endsWith("\\") || taskPath.includes("..") || /[\u0000-\u001f\u007f*?]/.test(taskPath)) {
      throw new Error("La ruta de la tarea programada no es válida");
    }
    if (taskPath.trim().toLowerCase() === "\\infraops\\") {
      throw new Error("La ruta de la tarea programada está reservada para operaciones internas");
    }
  }

  async getScheduledTaskState(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<ScheduledTaskState> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "scheduledTaskState", { taskName, taskPath }), {});
    return {
      taskName: String(result.taskName ?? taskName),
      taskPath: String(result.taskPath ?? taskPath),
      state: String(result.state ?? "Unknown"),
      enabled: asBool(result.enabled),
    };
  }

  async setScheduledTaskEnabled(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string, enabled: boolean): Promise<ScheduledTaskState> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setScheduledTask", { taskName, taskPath, enabled }), {});
    return {
      taskName: String(result.taskName ?? taskName),
      taskPath: String(result.taskPath ?? taskPath),
      state: String(result.state ?? "Unknown"),
      enabled: asBool(result.enabled),
    };
  }

  async getScheduledTaskRunState(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<ScheduledTaskState> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "scheduledTaskRunState", { taskName, taskPath }), {});
    return {
      taskName: String(result.taskName ?? taskName),
      taskPath: String(result.taskPath ?? taskPath),
      state: String(result.state ?? "Unknown"),
      enabled: asBool(result.enabled),
    };
  }

  async getScheduledTaskSnapshot(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<ScheduledTaskSnapshot> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "scheduledTaskSnapshot", { taskName, taskPath }), {});
    const exists = asBool(result.exists);
    const xml = exists && typeof result.xml === "string" && result.xml.length > 0 ? result.xml : null;
    if (exists && !xml) throw new Error("No se pudo exportar el XML de la tarea programada");
    if (xml && xml.length > 512 * 1024) throw new Error("El XML de la tarea programada excede el tamaño permitido");
    return { exists, xml };
  }

  private validateScheduledTaskDefinition(definition: ScheduledTaskDefinition): void {
    this.validateOperationName(definition.taskName, "El nombre de la tarea programada");
    this.validateTaskPath(definition.taskPath);
    if (isReservedWindowsTask(definition.taskPath, definition.taskName)) {
      throw new Error("La tarea programada está reservada para operaciones de energía");
    }
    if (!/^[A-Za-z]:\\(?:[A-Za-z0-9_.@#$&+()\- ]+\\)*[A-Za-z0-9_.@#$&+()\- ]+\.exe$/.test(definition.program) || definition.program.split("\\").some((part) => part === "." || part === ".." || part.trim() !== part) || isProtectedWindowsProgram(definition.program)) {
      throw new Error("El ejecutable de la tarea programada no es válido");
    }
    if (definition.arguments !== null && (definition.arguments.length > 500 || !/^[\x20-\x7E]*$/.test(definition.arguments))) {
      throw new Error("Los argumentos de la tarea programada no son válidos");
    }
    if (definition.triggerType === "daily") {
      if (!definition.startTime || !/^([01]\d|2[0-3]):[0-5]\d$/.test(definition.startTime)) throw new Error("La hora diaria de la tarea programada no es válida");
    } else if (definition.triggerType === "startup") {
      if (definition.startTime !== null) throw new Error("La tarea startup no acepta hora");
    } else {
      throw new Error("El trigger de la tarea programada no es válido");
    }
  }

  private normalizeScheduledTaskState(result: Record<string, unknown>, taskName: string, taskPath: string): ScheduledTaskState {
    return {
      taskName: String(result.taskName ?? taskName),
      taskPath: String(result.taskPath ?? taskPath),
      state: String(result.state ?? "Unknown"),
      enabled: asBool(result.enabled),
    };
  }

  async registerScheduledTask(server: ServerRecord, credentials: ServerCredentials, definition: ScheduledTaskDefinition, force: boolean): Promise<ScheduledTaskState> {
    this.validateScheduledTaskDefinition(definition);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "registerScheduledTask", {
      taskName: definition.taskName,
      taskPath: definition.taskPath,
      program: definition.program,
      arguments: definition.arguments,
      triggerType: definition.triggerType,
      startTime: definition.startTime,
      force: force === true,
    }), {});
    return this.normalizeScheduledTaskState(result, definition.taskName, definition.taskPath);
  }

  async unregisterScheduledTask(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<void> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    await this.run(server, credentials, "unregisterScheduledTask", { taskName, taskPath });
  }

  async restoreScheduledTask(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string, xml: string): Promise<ScheduledTaskState> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    if (!xml || xml.length > 512 * 1024) throw new Error("El XML de la tarea programada no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "restoreScheduledTask", { taskName, taskPath, xml }), {});
    return this.normalizeScheduledTaskState(result, taskName, taskPath);
  }

  async runScheduledTask(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<ScheduledTaskState> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "runScheduledTask", { taskName, taskPath }), {});
    return {
      taskName: String(result.taskName ?? taskName),
      taskPath: String(result.taskPath ?? taskPath),
      state: String(result.state ?? "Unknown"),
      enabled: asBool(result.enabled),
    };
  }

  async systemInfo(server: ServerRecord, credentials: ServerCredentials): Promise<SystemInfo> {
    return normalizeSystemInfo(await this.run(server, credentials, "systemInfo"));
  }

  async listeningPorts(server: ServerRecord, credentials: ServerCredentials): Promise<ListeningPort[]> {
    return normalizeListeningPorts(await this.run(server, credentials, "ports"));
  }

  async processByPort(server: ServerRecord, credentials: ServerCredentials, port: number): Promise<PortProcessInfo | null> {
    const validPort = validatePort(port);
    return normalizePortProcess(await this.run(server, credentials, "processByPort", { port: String(validPort) }), validPort);
  }

  async listProcesses(server: ServerRecord, credentials: ServerCredentials, options: ProcessQuery = {}): Promise<ProcessInfo[]> {
    const query = normalizeProcessQuery(options);
    const processes = normalizeProcesses(await this.run(server, credentials, "processes", { sortBy: query.sortBy }));
    return applyProcessQuery(processes, query);
  }

  async diskUsage(server: ServerRecord, credentials: ServerCredentials): Promise<DiskUsageEntry[]> {
    return normalizeDiskUsage(await this.run(server, credentials, "diskUsage"));
  }

  async tailLog(server: ServerRecord, credentials: ServerCredentials, query: LogTailQuery): Promise<LogTail> {
    const logQuery = normalizeLogQuery(query);
    if (logQuery.kind !== "eventlog") throw new Error("El conector WinRM solo admite registros de eventos");
    return normalizeLogTail(
      await this.run(server, credentials, "tailLog", {
        logName: logQuery.value,
        lines: String(logQuery.lines),
        ...(logQuery.level ? { level: logQuery.level } : {}),
        ...(logQuery.since ? { since: logQuery.since } : {}),
      }),
      `eventlog:${logQuery.value}`,
      logQuery.lines,
    );
  }

  async searchLogs(server: ServerRecord, credentials: ServerCredentials, query: LogSearchQuery): Promise<LogSearchResult> {
    const parsed = normalizeSearchQuery(query);
    if (parsed.kind !== "eventlog") throw new Error("El conector WinRM solo admite registros de eventos");
    validateSearchPattern(parsed.pattern);
    return normalizeLogSearch(
      await this.run(server, credentials, "searchLogs", {
        logName: parsed.value,
        pattern: parsed.pattern,
        lines: String(parsed.lines),
        maxMatches: String(parsed.maxMatches),
        ...(parsed.level ? { level: parsed.level } : {}),
        ...(parsed.since ? { since: parsed.since } : {}),
      }),
      `eventlog:${parsed.value}`,
      parsed.pattern,
      parsed.maxMatches,
    );
  }

  async logSources(server: ServerRecord, credentials: ServerCredentials): Promise<LogSources> {
    return normalizeLogSources(await this.run(server, credentials, "logSources"));
  }

  async systemUsers(server: ServerRecord, credentials: ServerCredentials): Promise<SystemAccounts> {
    return normalizeSystemAccounts(await this.run(server, credentials, "users"));
  }

  async networkInfo(server: ServerRecord, credentials: ServerCredentials): Promise<NetworkInfo> {
    return normalizeNetworkInfo(await this.run(server, credentials, "network"));
  }

  async networkProbe(server: ServerRecord, credentials: ServerCredentials, request: { mode: "ping" | "dns" | "tcp" | "traceroute"; target: string; port?: number }): Promise<NetworkProbeResult> {
    const query = validateNetworkProbe(request);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "networkProbe", {
      mode: query.mode,
      target: query.target,
      ...(query.port !== null ? { port: query.port } : {}),
    }), {});
    const addresses = Array.isArray(result.addresses) ? result.addresses.map(String).slice(0, 20) : [];
    const hops = Array.isArray(result.hops) ? result.hops.map((value) => String(value).slice(0, 200)).slice(0, 20) : [];
    return {
      mode: query.mode,
      target: query.target,
      port: query.port,
      success: asBool(result.success),
      addresses,
      ...(query.mode === "traceroute" ? { hops } : {}),
      summary: String(result.summary ?? (result.success ? "Comprobación correcta" : "Comprobación sin respuesta")).slice(0, 200),
    };
  }

  async exportEventLog(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: {
      logName: "Application" | "System" | "Security";
      level?: WindowsEventLogLevel;
      since?: string;
      maxEvents: number;
      format: "jsonl" | "csv";
    },
  ): Promise<WindowsEventLogExport> {
    if (!["Application", "System", "Security"].includes(request.logName)) throw new Error("El registro de eventos no está permitido");
    if (request.level !== undefined && !["critical", "error", "warning", "info", "debug"].includes(request.level)) throw new Error("El nivel de evento no es válido");
    if (!Number.isInteger(request.maxEvents) || request.maxEvents < 1 || request.maxEvents > 100) throw new Error("El máximo de eventos debe estar entre 1 y 100");
    if (request.format !== "jsonl" && request.format !== "csv") throw new Error("El formato de exportación no es válido");
    if (request.since !== undefined && Number.isNaN(Date.parse(request.since))) throw new Error("La fecha desde no es válida");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "exportEventLog", {
      logName: request.logName,
      level: request.level ?? null,
      since: request.since ?? null,
      maxEvents: request.maxEvents,
      format: request.format,
    }), {});
    let content = typeof result.content === "string" ? result.content : "";
    let truncated = asBool(result.truncated);
    if (content.length > 131_072) {
      content = content.slice(0, 131_072);
      truncated = true;
    }
    const lineCount = Number(result.lineCount);
    return {
      supported: asBool(result.supported),
      source: result.source === null || result.source === undefined || result.source === "" ? null : String(result.source).slice(0, 100),
      format: request.format,
      lineCount: Number.isFinite(lineCount) ? Math.max(0, Math.min(100, Math.round(lineCount))) : 0,
      truncated,
      content,
    };
  }

  async listDirectory(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest & { limit: number }): Promise<RemoteDirectoryListing> {
    return normalizeDirectoryListing(await this.run(server, credentials, "listDirectory", { root: request.root, path: request.path, limit: request.limit }), request.path, request.limit);
  }

  async readTextFile(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest & { maxBytes: number }): Promise<RemoteTextFile> {
    const maxBytes = Math.min(Math.max(1, request.maxBytes), MAX_TEXT_BYTES);
    return normalizeTextFile(await this.run(server, credentials, "readTextFile", { root: request.root, path: request.path, maxBytes }), request.path, maxBytes);
  }

  async searchFiles(server: ServerRecord, credentials: ServerCredentials, request: RemoteFileSearchRequest): Promise<RemoteFileSearchResult> {
    const pattern = validateSearchPattern(request.pattern);
    return normalizeFileSearch(
      await this.run(server, credentials, "searchFiles", { root: request.root, path: request.path, pattern }),
      request.path,
      pattern,
      request.maxResults,
    );
  }

  async folderUsage(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest): Promise<FolderUsage> {
    return normalizeFolderUsage(await this.run(server, credentials, "folderUsage", { root: request.root, path: request.path }), request.path);
  }

  async getPermissions(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest): Promise<FilePermissionInfo> {
    const result = asObject<Partial<FilePermissionInfo>>(await this.run(server, credentials, "getPermissions", { root: request.root, path: request.path }), {});
    return {
      path: result.path ?? request.path,
      owner: result.owner ?? null,
      group: result.group ?? null,
      mode: result.mode ?? null,
      acl: Array.isArray(result.acl) ? result.acl.map(String).slice(0, 50) : [],
    };
  }

  async listShares(server: ServerRecord, credentials: ServerCredentials): Promise<SharedFolderInfo[]> {
    return asArray<SharedFolderInfo>(await this.run(server, credentials, "listShares"));
  }

  async createFolder(server: ServerRecord, credentials: ServerCredentials, request: CreateFolderRequest): Promise<FileOperationResult> {
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "createFolder", { root: request.root, path: request.path }), {});
    return { path: result.path ?? request.path, summary: result.summary ?? "Carpeta creada" };
  }

  async writeTextFile(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { content: string; overwrite: boolean },
  ): Promise<FileOperationResult> {
    if (typeof request.content !== "string" || typeof request.overwrite !== "boolean") throw new Error("Los parámetros de escritura de archivo no son válidos");
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "writeTextFile", {
      root: request.root,
      path: request.path,
      content: request.content,
      overwrite: request.overwrite,
    }), {});
    return { path: result.path ?? request.path, summary: result.summary ?? "Archivo de texto escrito" };
  }

  async copyPath(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { destination: string; overwrite: boolean },
  ): Promise<FileOperationResult> {
    if (typeof request.destination !== "string" || request.destination.length === 0 || typeof request.overwrite !== "boolean") {
      throw new Error("Los parámetros de copia de ruta no son válidos");
    }
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "copyPath", {
      root: request.root,
      path: request.path,
      destination: request.destination,
      overwrite: request.overwrite,
    }), {});
    return { path: result.path ?? request.destination, summary: result.summary ?? "Ruta copiada" };
  }

  async movePath(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { destination: string; overwrite: boolean },
  ): Promise<FileOperationResult> {
    if (typeof request.destination !== "string" || request.destination.length === 0 || typeof request.overwrite !== "boolean") {
      throw new Error("Los parámetros de movimiento de ruta no son válidos");
    }
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "movePath", {
      root: request.root,
      path: request.path,
      destination: request.destination,
      overwrite: request.overwrite,
    }), {});
    return { path: result.path ?? request.destination, summary: result.summary ?? "Ruta movida" };
  }

  async deletePath(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { recursive: boolean },
  ): Promise<FileOperationResult> {
    if (typeof request.recursive !== "boolean") throw new Error("Los parámetros de eliminación de ruta no son válidos");
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "deletePath", {
      root: request.root,
      path: request.path,
      recursive: request.recursive,
    }), {});
    return { path: result.path ?? request.path, summary: result.summary ?? "Ruta eliminada" };
  }

  async createSharedFolder(server: ServerRecord, credentials: ServerCredentials, request: CreateSharedFolderRequest): Promise<FileOperationResult> {
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "createSharedFolder", {
      root: request.root,
      path: request.path,
      shareName: request.shareName,
      principal: request.principal,
      access: request.access ?? "read",
    }), {});
    return { path: result.path ?? request.path, summary: result.summary ?? "Carpeta compartida creada" };
  }

  async setPermissions(server: ServerRecord, credentials: ServerCredentials, request: SetPermissionsRequest): Promise<FileOperationResult> {
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "setPermissions", {
      root: request.root,
      path: request.path,
      owner: request.owner,
      acl: request.acl ?? [],
      recursive: request.recursive === true,
    }), {});
    return { path: result.path ?? request.path, summary: result.summary ?? "Permisos actualizados" };
  }

  async listCertificates(server: ServerRecord, credentials: ServerCredentials): Promise<CertificateInfo[]> {
    return normalizeCertificates(await this.run(server, credentials, "listCertificates"));
  }

  async listPackages(server: ServerRecord, credentials: ServerCredentials, options: { filter?: string; limit: number }): Promise<PackageInfo[]> {
    const limit = Math.min(Math.max(1, options.limit), 200);
    return normalizePackages(await this.run(server, credentials, "listPackages"), options.filter, limit);
  }

  async pendingUpdates(server: ServerRecord, credentials: ServerCredentials): Promise<PackageUpdate[]> {
    return normalizePendingUpdates(await this.run(server, credentials, "pendingUpdates"));
  }

  async listFirewallRules(server: ServerRecord, credentials: ServerCredentials, limit: number): Promise<FirewallRuleInfo[]> {
    const resolved = Math.min(Math.max(1, limit), 200);
    return normalizeFirewallRules(await this.run(server, credentials, "listFirewallRules"), resolved);
  }

  async listScheduledTasks(server: ServerRecord, credentials: ServerCredentials, limit: number): Promise<ScheduledTaskInfo[]> {
    const resolved = Math.min(Math.max(1, limit), 200);
    return normalizeScheduledTasks(await this.run(server, credentials, "listScheduledTasks"), resolved);
  }

  async rebootRequired(server: ServerRecord, credentials: ServerCredentials): Promise<RebootStatus> {
    return normalizeRebootStatus(await this.run(server, credentials, "rebootRequired"));
  }

  async timeSync(server: ServerRecord, credentials: ServerCredentials): Promise<TimeSyncStatus> {
    return normalizeTimeSync(await this.run(server, credentials, "timeSync"));
  }

  async listConnections(server: ServerRecord, credentials: ServerCredentials, limit: number): Promise<NetworkConnectionInfo[]> {
    const resolved = Math.min(Math.max(1, limit), 200);
    return normalizeConnections(await this.run(server, credentials, "listConnections"), resolved);
  }
}
