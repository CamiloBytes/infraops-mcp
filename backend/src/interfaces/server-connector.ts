import type { HealthSnapshot, ServerRecord, ServerCredentials, ServiceAction, ServiceInfo } from "../types/domain.js";

export const adminCommandIds = [
  "hostname",
  "uptime",
  "disk_usage",
  "memory_usage",
  "nginx_status",
  "nginx_test",
  "nginx_start",
  "nginx_reload",
  "nginx_restart",
] as const;

export type AdminCommandId = (typeof adminCommandIds)[number];

export interface RemoteFileSummary {
  fileName: string;
  size: number;
  modifiedAt: string;
}

export interface SystemInfo {
  hostname: string;
  os: string;
  kernel: string;
  architecture: string;
  uptime: string;
  loadAverage: string;
  cpuCount: number | null;
  memory: string;
}

export interface ListeningPort {
  protocol: "tcp";
  address: string;
  port: number;
  process: string | null;
  pid: number | null;
}

export interface PortProcessInfo {
  port: number;
  protocol: "tcp";
  address: string;
  process: string | null;
  pid: number | null;
  user: string | null;
  command: string | null;
  workingDirectory: string | null;
}

export interface ProcessInfo {
  user: string | null;
  pid: number;
  cpuPercent: number | null;
  memoryPercent: number | null;
  memoryMb: number | null;
  name: string;
  command: string | null;
}

export type ProcessSort = "cpu" | "memory";

export interface ProcessQuery {
  limit?: number;
  sortBy?: ProcessSort;
  filter?: string;
}

export interface DiskUsageEntry {
  filesystem: string;
  mountPoint: string;
  size: string;
  used: string;
  available: string;
  usePercent: string;
}

export interface SystemUser {
  username: string;
  uid: number | null;
  home: string | null;
  shell: string | null;
  enabled: boolean | null;
  description: string | null;
}

export interface SystemGroup {
  name: string;
  gid: number | null;
}

export interface SystemAccounts {
  users: SystemUser[];
  groups: SystemGroup[];
}

export interface NetworkInterfaceInfo {
  name: string;
  family: "ipv4" | "ipv6";
  address: string;
}

export interface NetworkInfo {
  interfaces: NetworkInterfaceInfo[];
  routes: string[];
  dnsServers: string[];
}

export type LogSourceKind = "unit" | "file" | "eventlog";
export type LogLevel = "debug" | "info" | "warning" | "error" | "critical";

export interface LogTailQuery {
  kind: LogSourceKind;
  value: string;
  lines?: number;
  level?: LogLevel;
  since?: string;
}

export interface LogTail {
  source: string;
  lines: string[];
}

export interface LogSearchQuery {
  kind: LogSourceKind;
  value: string;
  pattern: string;
  lines?: number;
  maxMatches?: number;
  level?: LogLevel;
  since?: string;
}

export interface LogSearchMatch {
  line: number;
  text: string;
}

export interface LogSearchResult {
  source: string;
  pattern: string;
  matches: LogSearchMatch[];
  truncated: boolean;
}

export interface LogSources {
  files: string[];
  units: string[];
  eventLogs: string[];
}

export interface RemotePathRequest {
  root: string;
  path: string;
}

export interface RemoteDirectoryEntry {
  name: string;
  type: "file" | "directory" | "symlink" | "other";
  size: number | null;
  modifiedAt: string | null;
}

export interface RemoteDirectoryListing {
  path: string;
  entries: RemoteDirectoryEntry[];
  truncated: boolean;
}

export interface RemoteTextFile {
  path: string;
  size: number;
  content: string;
  truncated: boolean;
}

export interface RemoteFileSearchRequest extends RemotePathRequest {
  pattern: string;
  maxResults: number;
}

export interface RemoteFileMatch {
  path: string;
  name: string;
  type: "file" | "directory" | "symlink" | "other";
  size: number | null;
  modifiedAt: string | null;
}

export interface RemoteFileSearchResult {
  root: string;
  pattern: string;
  matches: RemoteFileMatch[];
  scanned: number;
  truncated: boolean;
}

export interface FolderUsage {
  path: string;
  bytes: number;
  humanSize: string;
}

export interface FilePermissionInfo {
  path: string;
  owner: string | null;
  group: string | null;
  mode: string | null;
  acl: string[];
}

export interface SharedFolderInfo {
  name: string;
  path: string | null;
  description: string | null;
  permissions: string[];
}

export type CreateFolderRequest = RemotePathRequest;

export interface CreateSharedFolderRequest extends RemotePathRequest {
  shareName?: string;
  owner?: string;
  group?: string;
  mode?: string;
  principal?: string;
  access?: "read" | "modify" | "full";
}

export interface PermissionAclEntry {
  principal: string;
  rights: "read" | "modify" | "full";
  access: "allow" | "deny";
}

export interface SetPermissionsRequest extends RemotePathRequest {
  mode?: string;
  owner?: string;
  group?: string;
  acl?: PermissionAclEntry[];
  recursive?: boolean;
}

export interface FileOperationResult {
  path: string;
  summary: string;
}

export interface CertificateInfo {
  subject: string;
  issuer: string | null;
  validFrom: string | null;
  validTo: string;
  daysRemaining: number | null;
  source: string;
  serialNumber: string | null;
  thumbprint: string | null;
}

export interface PackageInfo {
  name: string;
  version: string;
}

export interface PackageUpdate {
  name: string;
  currentVersion: string | null;
  availableVersion: string | null;
  repository?: string | null;
}

export interface FirewallRuleInfo {
  name: string;
  action: string | null;
  details: string;
}

export interface ScheduledTaskInfo {
  name: string;
  schedule: string | null;
  nextRun: string | null;
  state: string | null;
  source: string | null;
}

export interface RebootStatus {
  required: boolean;
  reasons: string[];
}

export interface TimeSyncStatus {
  synchronized: boolean | null;
  configured: boolean | null;
  timezone: string | null;
  detail: string | null;
}

export interface NetworkConnectionInfo {
  protocol: string;
  localAddress: string;
  localPort: number | null;
  remoteAddress: string | null;
  remotePort: number | null;
  state: string;
  process: string | null;
  pid: number | null;
}

export const allowedLogFiles = [
  "/var/log/syslog",
  "/var/log/messages",
  "/var/log/auth.log",
  "/var/log/secure",
  "/var/log/nginx/access.log",
  "/var/log/nginx/error.log",
  "/var/log/apache2/access.log",
  "/var/log/apache2/error.log",
] as const;

export const allowedWindowsEventLogs = ["Application", "System", "Security"] as const;

export const connectorCapabilityIds = [
  "admin",
  "diagnostics",
  "files",
  "inventory",
  "terminal",
  "linux.sysctl",
  "linux.systemd",
  "linux.firewall",
  "linux.package",
  "linux.access",
  "linux.web",
  "linux.power",
  "linux.security",
  "linux.files",
  "linux.storage",
  "linux.network",
  "linux.kernel",
  "linux.cron",
  "linux.logs",
  "linux.backup",
  "linux.apps",
  "linux.tls",
  "windows.service",
  "windows.firewall",
  "windows.scheduled_task",
  "windows.iis",
  "windows.identity",
  "windows.process",
  "windows.update",
  "windows.power",
  "windows.registry",
  "windows.storage",
  "windows.certificate",
  "windows.vss",
  "windows.approved_powershell",
] as const;

export type ConnectorCapability = (typeof connectorCapabilityIds)[number];

export interface ServerConnector {
  readonly capabilities: readonly ConnectorCapability[];
  checkConnection(server: ServerRecord, credentials: ServerCredentials): Promise<void>;
  health(server: ServerRecord, credentials: ServerCredentials): Promise<HealthSnapshot>;
  listServices(server: ServerRecord, credentials: ServerCredentials): Promise<ServiceInfo[]>;
  changeService(server: ServerRecord, credentials: ServerCredentials, serviceName: string, serviceAction: ServiceAction): Promise<string>;
}

export interface NetworkProbeResult {
  mode: "ping" | "dns" | "tcp" | "traceroute";
  target: string;
  port: number | null;
  success: boolean;
  addresses: string[];
  hops?: string[];
  summary: string;
}

export type WindowsEventLogLevel = "critical" | "error" | "warning" | "info" | "debug";

export interface WindowsEventLogExport {
  supported: boolean;
  source: string | null;
  format: "jsonl" | "csv";
  lineCount: number;
  truncated: boolean;
  content: string;
}

export interface ServerDiagnosticsConnector {
  networkProbe(server: ServerRecord, credentials: ServerCredentials, request: { mode: "ping" | "dns" | "tcp" | "traceroute"; target: string; port?: number }): Promise<NetworkProbeResult>;
  exportEventLog(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: {
      logName: "Application" | "System" | "Security";
      level?: WindowsEventLogLevel;
      since?: string;
      maxEvents: number;
      format: "jsonl" | "csv";
    },
  ): Promise<WindowsEventLogExport>;
  systemInfo(server: ServerRecord, credentials: ServerCredentials): Promise<SystemInfo>;
  listeningPorts(server: ServerRecord, credentials: ServerCredentials): Promise<ListeningPort[]>;
  processByPort(server: ServerRecord, credentials: ServerCredentials, port: number): Promise<PortProcessInfo | null>;
  listProcesses(server: ServerRecord, credentials: ServerCredentials, options?: ProcessQuery): Promise<ProcessInfo[]>;
  diskUsage(server: ServerRecord, credentials: ServerCredentials): Promise<DiskUsageEntry[]>;
  tailLog(server: ServerRecord, credentials: ServerCredentials, query: LogTailQuery): Promise<LogTail>;
  searchLogs(server: ServerRecord, credentials: ServerCredentials, query: LogSearchQuery): Promise<LogSearchResult>;
  logSources(server: ServerRecord, credentials: ServerCredentials): Promise<LogSources>;
  systemUsers(server: ServerRecord, credentials: ServerCredentials): Promise<SystemAccounts>;
  networkInfo(server: ServerRecord, credentials: ServerCredentials): Promise<NetworkInfo>;
}

export interface ServerFilesConnector {
  listDirectory(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest & { limit: number }): Promise<RemoteDirectoryListing>;
  readTextFile(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest & { maxBytes: number }): Promise<RemoteTextFile>;
  searchFiles(server: ServerRecord, credentials: ServerCredentials, request: RemoteFileSearchRequest): Promise<RemoteFileSearchResult>;
  folderUsage(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest): Promise<FolderUsage>;
  getPermissions(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest): Promise<FilePermissionInfo>;
  listShares(server: ServerRecord, credentials: ServerCredentials): Promise<SharedFolderInfo[]>;
  createFolder(server: ServerRecord, credentials: ServerCredentials, request: CreateFolderRequest): Promise<FileOperationResult>;
  writeTextFile(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { content: string; overwrite: boolean },
  ): Promise<FileOperationResult>;
  copyPath(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { destination: string; overwrite: boolean },
  ): Promise<FileOperationResult>;
  movePath(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { destination: string; overwrite: boolean },
  ): Promise<FileOperationResult>;
  deletePath(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { recursive: boolean },
  ): Promise<FileOperationResult>;
  createSharedFolder(server: ServerRecord, credentials: ServerCredentials, request: CreateSharedFolderRequest): Promise<FileOperationResult>;
  setPermissions(server: ServerRecord, credentials: ServerCredentials, request: SetPermissionsRequest): Promise<FileOperationResult>;
}

export interface IisSiteBinding {
  protocol: string;
  bindingInformation: string;
  certificateThumbprint: string | null;
  sslFlags: string | null;
}

export interface IisBindingState {
  siteName: string;
  protocol: "http" | "https";
  port: number;
  hostHeader: string | null;
  exists: boolean;
  certificateThumbprint: string | null;
}

export interface IisAppPoolStartModeState {
  appPoolName: string;
  startMode: "ondemand" | "alwaysrunning";
}

export interface IisSiteInfo {
  name: string;
  state: string;
  physicalPath: string | null;
  logDirectory: string | null;
  bindings: IisSiteBinding[];
}

export interface IisApplicationInfo {
  siteName: string;
  path: string;
  applicationPool: string | null;
  physicalPath: string | null;
  enabledProtocols: string | null;
}

export interface IisVirtualDirectoryInfo {
  siteName: string;
  path: string;
  physicalPath: string | null;
  applicationPool: string | null;
}

export interface IisAppPoolInfo {
  name: string;
  state: string;
  managedRuntimeVersion: string | null;
}

export interface IisInventory {
  supported: boolean;
  sites: IisSiteInfo[];
  appPools: IisAppPoolInfo[];
  applications: IisApplicationInfo[];
  virtualDirectories: IisVirtualDirectoryInfo[];
}

export interface WindowsOsDetails {
  caption: string;
  version: string;
  build: string;
  architecture: string;
  installedAt: string | null;
  lastBootAt: string | null;
}

export interface WindowsHardwareDetails {
  manufacturer: string | null;
  model: string | null;
  totalMemoryBytes: number | null;
  processorNames: string[];
}

export interface WindowsBiosDetails {
  manufacturer: string | null;
  version: string | null;
  releaseDate: string | null;
}

export interface WindowsLicenseInfo {
  name: string;
  description: string | null;
  licenseStatus: string | null;
}

export interface WindowsPhysicalDiskInfo {
  index: number;
  friendlyName: string;
  mediaType: string | null;
  sizeBytes: number | null;
  healthStatus: string | null;
}

export interface WindowsDetails {
  supported: boolean;
  os: WindowsOsDetails | null;
  hardware: WindowsHardwareDetails | null;
  bios: WindowsBiosDetails | null;
  licensing: WindowsLicenseInfo[];
  physicalDisks: WindowsPhysicalDiskInfo[];
}

export interface WindowsFeatureInfo {
  name: string;
  displayName: string;
  state: string;
}

export interface WindowsFeaturesInventory {
  supported: boolean;
  source: "windows_feature" | "optional_feature" | null;
  features: WindowsFeatureInfo[];
}

export interface WindowsVolumeInfo {
  driveLetter: string;
  label: string | null;
  fileSystem: string | null;
  healthStatus: string | null;
  sizeBytes: number | null;
  freeBytes: number | null;
  usedPercent: number | null;
  bitLockerStatus: string | null;
  bitLockerProtectionStatus: string | null;
  encryptedPercent: number | null;
}

export interface WindowsVolumesInventory {
  supported: boolean;
  bitLockerAvailable: boolean;
  volumes: WindowsVolumeInfo[];
}

export interface WindowsHotfixInfo {
  hotfixId: string;
  description: string | null;
  caption: string | null;
  installedBy: string | null;
  installedOn: string | null;
}

export interface WindowsHotfixesInventory {
  supported: boolean;
  hotfixes: WindowsHotfixInfo[];
}

export interface WindowsFirewallProfile {
  name: string;
  enabled: boolean;
  defaultInboundAction: string | null;
  defaultOutboundAction: string | null;
  logBlocked: boolean | null;
  logAllowed: boolean | null;
  logFileName: string | null;
  logMaxSizeKilobytes: number | null;
}

export interface WindowsFirewallPolicyRule {
  name: string;
  displayName: string;
  enabled: boolean;
  direction: string | null;
  action: string | null;
  profile: string | null;
  description: string | null;
}

export interface WindowsFirewallPolicy {
  supported: boolean;
  profiles: WindowsFirewallProfile[];
  rules: WindowsFirewallPolicyRule[];
  truncated: boolean;
}

export type WindowsFirewallProfileName = "domain" | "private" | "public";

export interface WindowsFirewallProfileState {
  profile: WindowsFirewallProfileName;
  enabled: boolean;
  defaultInboundAction: "allow" | "block";
  defaultOutboundAction: "allow" | "block";
  logBlocked: boolean;
  logAllowed: boolean;
  logFileName: string | null;
  logMaxSizeKilobytes: number | null;
}

export type WindowsNetworkProfileCategory = "domain" | "private" | "public" | "unknown";

export interface WindowsNetworkProfileInfo {
  interfaceIndex: number;
  name: string;
  interfaceAlias: string;
  networkCategory: WindowsNetworkProfileCategory;
  ipv4Connectivity: string | null;
  ipv6Connectivity: string | null;
}

export interface WindowsNetworkProfilesInventory {
  supported: boolean;
  profiles: WindowsNetworkProfileInfo[];
}

export interface WindowsNetworkProfileState {
  interfaceIndex: number;
  name: string;
  interfaceAlias: string;
  networkCategory: WindowsNetworkProfileCategory;
}

export interface WindowsStorageDiskInfo {
  number: number;
  friendlyName: string;
  serialNumber: string | null;
  mediaType: string | null;
  busType: string | null;
  sizeBytes: number | null;
  healthStatus: string | null;
  operationalStatus: string | null;
  usage: string | null;
  firmwareVersion: string | null;
  temperatureCelsius: number | null;
  wearPercent: number | null;
  powerOnHours: number | null;
  readErrorsTotal: number | null;
  writeErrorsTotal: number | null;
}

export interface WindowsDisksInventory {
  supported: boolean;
  smartAvailable: boolean;
  disks: WindowsStorageDiskInfo[];
}

export interface WindowsDiskQuotaEntry {
  volume: string | null;
  user: string | null;
  usedBytes: number | null;
  limitBytes: number | null;
  warningLimitBytes: number | null;
  status: string | null;
}

export interface WindowsDiskQuotasInventory {
  supported: boolean;
  quotasAvailable: boolean;
  quotas: WindowsDiskQuotaEntry[];
}

export interface WindowsCertificateInfo {
  store: string;
  thumbprint: string;
  subject: string;
  issuer: string | null;
  serialNumber: string | null;
  notBefore: string | null;
  notAfter: string | null;
  daysRemaining: number | null;
  hasPrivateKey: boolean;
  friendlyName: string | null;
}

export interface WindowsCertificatesInventory {
  supported: boolean;
  certificates: WindowsCertificateInfo[];
}

export interface WindowsCertificateState {
  store: "my";
  thumbprint: string;
  exists: boolean;
  subject: string | null;
  notAfter: string | null;
  hasPrivateKey: boolean;
}

export interface WindowsVolumeExtendState {
  driveLetter: string;
  exists: boolean;
  sizeBytes: number | null;
  maxSupportedBytes: number | null;
  fileSystem: string | null;
  partitionNumber: number | null;
}

export interface WindowsVolumeCreationState {
  driveLetter: string;
  volumeExists: boolean;
  volumeSizeBytes: number | null;
  fileSystem: string | null;
  diskNumber: number;
  diskExists: boolean;
  diskSizeBytes: number | null;
  diskAllocatedBytes: number | null;
  diskFreeBytes: number | null;
  partitionStyle: string | null;
}

export interface WindowsRestorePointState {
  supported: boolean;
  description: string;
  exists: boolean;
  sequenceNumber: number | null;
  createdAt: string | null;
}

export interface ApprovedPowerShellRequest {
  scriptId: string;
  script: string;
  scriptHash: string;
  params: Record<string, unknown>;
}

export interface ApprovedPowerShellResult {
  scriptId: string;
  result: unknown;
}

export interface WindowsShadowCopyInfo {
  id: string;
  volume: string | null;
  deviceObject: string | null;
  installedAt: string | null;
}

export interface WindowsShadowStorageInfo {
  volume: string | null;
  diffVolume: string | null;
  usedBytes: number | null;
  allocatedBytes: number | null;
  maxBytes: number | null;
}

export interface WindowsVssInventory {
  supported: boolean;
  vssAvailable: boolean;
  shadowCopies: WindowsShadowCopyInfo[];
  shadowStorage: WindowsShadowStorageInfo[];
}

export interface WindowsSessionInfo {
  logonId: string;
  username: string | null;
  domain: string | null;
  logonType: number | null;
  sessionKind: "interactive" | "rdp" | "cached" | "other";
  startTime: string | null;
}

export interface WindowsSessionsInventory {
  supported: boolean;
  sessions: WindowsSessionInfo[];
}

export interface WindowsLocalUserInfo {
  name: string;
  sid: string | null;
  enabled: boolean;
  description: string | null;
  lastLogon: string | null;
  passwordExpires: string | null;
}

export interface WindowsLocalGroupInfo {
  name: string;
  sid: string | null;
  description: string | null;
  members: string[];
}

export interface WindowsLocalUsersInventory {
  supported: boolean;
  users: WindowsLocalUserInfo[];
  groups: WindowsLocalGroupInfo[];
}

export interface ServerInventoryConnector {
  listCertificates(server: ServerRecord, credentials: ServerCredentials): Promise<CertificateInfo[]>;
  listPackages(server: ServerRecord, credentials: ServerCredentials, options: { filter?: string; limit: number }): Promise<PackageInfo[]>;
  pendingUpdates(server: ServerRecord, credentials: ServerCredentials): Promise<PackageUpdate[]>;
  listFirewallRules(server: ServerRecord, credentials: ServerCredentials, limit: number): Promise<FirewallRuleInfo[]>;
  listScheduledTasks(server: ServerRecord, credentials: ServerCredentials, limit: number): Promise<ScheduledTaskInfo[]>;
  rebootRequired(server: ServerRecord, credentials: ServerCredentials): Promise<RebootStatus>;
  timeSync(server: ServerRecord, credentials: ServerCredentials): Promise<TimeSyncStatus>;
  listConnections(server: ServerRecord, credentials: ServerCredentials, limit: number): Promise<NetworkConnectionInfo[]>;
  getIisInventory(server: ServerRecord, credentials: ServerCredentials): Promise<IisInventory>;
  getWindowsDetails(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsDetails>;
  getWindowsFeatures(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsFeaturesInventory>;
  getWindowsVolumes(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsVolumesInventory>;
  getWindowsHotfixes(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsHotfixesInventory>;
  getWindowsFirewallPolicy(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsFirewallPolicy>;
  getWindowsVssInventory(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsVssInventory>;
  getWindowsSessions(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsSessionsInventory>;
  getWindowsNetworkProfiles(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsNetworkProfilesInventory>;
  getWindowsLocalUsers(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsLocalUsersInventory>;
  getWindowsUpdateCompliance(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsUpdateCompliance>;
  getWindowsDisksInventory(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsDisksInventory>;
  getWindowsDiskQuotasInventory(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsDiskQuotasInventory>;
  getWindowsCertificates(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsCertificatesInventory>;
  getLinuxSshConfig(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSshConfigInventory>;
  getLinuxWebInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxWebInventory>;
  getLinuxSystemInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSystemInventory>;
  getLinuxSecurityInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSecurityInventory>;
  getLinuxQuotaInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxQuotaInventory>;
  getLinuxSharesInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSharesInventory>;
  getLinuxStorageInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxStorageInventory>;
  getLinuxNetworkInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxNetworkInventory>;
  getLinuxLogInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxLogInventory>;
  getLinuxBackupInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxBackupInventory>;
  getLinuxRepositoriesInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxRepositoriesInventory>;
  getLinuxHardeningInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxHardeningInventory>;
  getLinuxAppsInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxAppsInventory>;
  getLinuxTlsInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxTlsInventory>;
}

export interface FirewallRuleUpdateRequest {
  action?: "allow" | "block";
  profile?: "any" | "domain" | "private" | "public";
}

export interface FirewallRuleState {
  name: string;
  enabled: boolean;
  profile: string | null;
  direction: string | null;
  action: string | null;
}

export interface ScheduledTaskDefinition {
  taskName: string;
  taskPath: string;
  program: string;
  arguments: string | null;
  triggerType: "startup" | "daily";
  startTime: string | null;
}

export interface ScheduledTaskSnapshot {
  exists: boolean;
  xml: string | null;
}

export interface ScheduledTaskState {
  taskName: string;
  taskPath: string;
  state: string;
  enabled: boolean;
}

export interface SysctlValueState {
  key: string;
  value: string;
}

export interface SystemdUnitEnabledState {
  unitName: string;
  state: string;
  enabled: boolean;
}

export type SystemdUnitAction = "start" | "stop" | "restart" | "reload";

export interface SystemdUnitActiveState {
  unitName: string;
  state: string;
  active: boolean;
}

export type LinuxFirewallBackend = "ufw" | "firewalld";

export interface LinuxFirewallPortRule {
  port: number;
  protocol: "tcp" | "udp";
}

export interface LinuxFirewallPortState extends LinuxFirewallPortRule {
  backend: LinuxFirewallBackend;
  active: boolean;
  present: boolean;
}

export type LinuxPackageManager = "apt" | "dnf" | "yum" | "zypper";

export interface LinuxPackageState {
  packageName: string;
  manager: LinuxPackageManager;
  installed: boolean;
  version: string | null;
}

export interface LinuxSecurityUpdate {
  name: string;
  currentVersion: string | null;
  availableVersion: string | null;
  repository: string | null;
}

export interface LinuxSecurityUpdatesState {
  manager: LinuxPackageManager;
  updates: LinuxSecurityUpdate[];
}

export interface LinuxPackageCacheState {
  manager: LinuxPackageManager;
  populated: boolean;
}

export interface LinuxUserState {
  userName: string;
  exists: boolean;
  uid: number | null;
  gid: number | null;
  home: string | null;
  shell: string | null;
  locked: boolean | null;
  isSystem: boolean;
}

export interface LinuxGroupState {
  groupName: string;
  exists: boolean;
  gid: number | null;
  members: string[];
  isSystem: boolean;
}

export interface LinuxSshDirectiveState {
  directive: string;
  value: string;
  dropInFile: string;
  dropInContent: string | null;
}

export interface LinuxSshConfigInventory {
  supported: boolean;
  effective: Record<string, string>;
  hostKeyFingerprints: string[];
}

export type LinuxWebServiceName = "nginx" | "apache2" | "httpd" | "haproxy" | "caddy";
export type LinuxWebSiteServer = "nginx" | "apache2" | "httpd";

export interface LinuxWebServiceState {
  service: LinuxWebServiceName;
  unit: string;
  installed: boolean;
  active: boolean;
  version: string | null;
  configTestOk: boolean | null;
  configTestMessage: string | null;
}

export interface LinuxWebSiteState {
  webServer: LinuxWebSiteServer;
  siteName: string;
  available: boolean;
  enabled: boolean;
  service: LinuxWebServiceState;
}

export interface LinuxWebSiteCreateInput {
  webServer: LinuxWebSiteServer;
  siteName: string;
  port: number;
  serverName: string;
  documentRoot: string;
  tlsCertificateName?: string;
}

export interface LinuxAuthorizedKeyState {
  userName: string;
  file: string;
  present: boolean;
  userExists: boolean;
  isSystem: boolean;
}

export interface LinuxSudoersTemplateState {
  template: string;
  groupName: string;
  file: string;
  present: boolean;
  groupExists: boolean;
  isSystem: boolean;
}

export type LinuxPowerAction = "restart" | "shutdown";

export interface LinuxPowerState {
  scheduled: boolean;
  action: LinuxPowerAction | null;
  scheduledAt: string | null;
}

export interface LinuxPowerConnector {
  getLinuxPowerState(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxPowerState>;
  scheduleLinuxPower(server: ServerRecord, credentials: ServerCredentials, action: LinuxPowerAction, delaySeconds: number): Promise<LinuxPowerState>;
  cancelLinuxPower(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxPowerState>;
}

export type LinuxSelinuxMode = "enforcing" | "permissive";
export type LinuxApparmorMode = "enforce" | "complain";

export interface LinuxSecurityInventory {
  supported: boolean;
  selinux: {
    available: boolean;
    mode: "enforcing" | "permissive" | "disabled" | null;
    policy: string | null;
    booleans: Array<{ name: string; enabled: boolean }>;
  };
  apparmor: {
    available: boolean;
    enabled: boolean;
    manageable: boolean;
    profiles: Array<{ name: string; mode: "enforce" | "complain" }>;
  };
}

export interface LinuxSelinuxModeState {
  available: boolean;
  mode: "enforcing" | "permissive" | "disabled" | null;
}

export interface LinuxSelinuxBooleanState {
  available: boolean;
  exists: boolean;
  enabled: boolean | null;
}

export interface LinuxApparmorProfileState {
  available: boolean;
  exists: boolean;
  mode: LinuxApparmorMode | null;
  manageable: boolean;
}

export interface LinuxSecurityConnector {
  getLinuxSecurityInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSecurityInventory>;
  getLinuxSelinuxModeState(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSelinuxModeState>;
  setLinuxSelinuxMode(server: ServerRecord, credentials: ServerCredentials, mode: LinuxSelinuxMode): Promise<LinuxSelinuxModeState>;
  getLinuxSelinuxBooleanState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxSelinuxBooleanState>;
  setLinuxSelinuxBoolean(server: ServerRecord, credentials: ServerCredentials, name: string, enabled: boolean): Promise<LinuxSelinuxBooleanState>;
  getLinuxApparmorProfileState(server: ServerRecord, credentials: ServerCredentials, profile: string): Promise<LinuxApparmorProfileState>;
  setLinuxApparmorProfileMode(server: ServerRecord, credentials: ServerCredentials, profile: string, mode: LinuxApparmorMode): Promise<LinuxApparmorProfileState>;
}

export interface LinuxFileAclEntry {
  type: "user" | "group";
  name: string;
  permissions: string;
}

export interface LinuxFileAclState {
  available: boolean;
  exists: boolean;
  entries: LinuxFileAclEntry[];
  rawBase64: string;
}

export interface LinuxQuotaEntry {
  filesystem: string;
  name: string;
  usedKb: number;
  softKb: number;
  hardKb: number;
}

export interface LinuxQuotaInventory {
  supported: boolean;
  filesystems: Array<{ mountpoint: string; options: string }>;
  users: LinuxQuotaEntry[];
  groups: LinuxQuotaEntry[];
}

export interface LinuxQuotaState {
  available: boolean;
  exists: boolean;
  filesystem: string;
  targetType: "user" | "group";
  name: string;
  usedKb: number | null;
  softKb: number | null;
  hardKb: number | null;
}

export interface LinuxSharesInventory {
  supported: boolean;
  samba: { available: boolean; active: boolean; shares: SharedFolderInfo[] };
  nfs: { available: boolean; exports: Array<{ name: string; path: string; clients: string; options: string }> };
}

export interface LinuxNfsExportState {
  available: boolean;
  name: string;
  present: boolean;
  content: string | null;
  path: string | null;
  clients: string | null;
  options: string | null;
}

export interface LinuxSambaShareState {
  available: boolean;
  name: string;
  present: boolean;
  path: string | null;
  readOnly: boolean | null;
}

export interface LinuxFilesConnector {
  getLinuxFileAclState(server: ServerRecord, credentials: ServerCredentials, root: string, path: string): Promise<LinuxFileAclState>;
  setLinuxFileAcl(server: ServerRecord, credentials: ServerCredentials, root: string, path: string, entries: LinuxFileAclEntry[]): Promise<LinuxFileAclState>;
  restoreLinuxFileAcl(server: ServerRecord, credentials: ServerCredentials, root: string, path: string, rawBase64: string): Promise<LinuxFileAclState>;
  removeLinuxFileAcl(server: ServerRecord, credentials: ServerCredentials, root: string, path: string, entries: Array<{ type: "user" | "group"; name: string }>): Promise<LinuxFileAclState>;
  getLinuxQuotaInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxQuotaInventory>;
  getLinuxQuotaState(server: ServerRecord, credentials: ServerCredentials, targetType: "user" | "group", name: string, filesystem: string): Promise<LinuxQuotaState>;
  setLinuxQuota(server: ServerRecord, credentials: ServerCredentials, targetType: "user" | "group", name: string, filesystem: string, softKb: number, hardKb: number): Promise<LinuxQuotaState>;
  getLinuxSharesInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSharesInventory>;
  getLinuxNfsExportState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxNfsExportState>;
  setLinuxNfsExport(server: ServerRecord, credentials: ServerCredentials, name: string, content: string | null): Promise<LinuxNfsExportState>;
  getLinuxSambaShareState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxSambaShareState>;
  setLinuxSambaShare(server: ServerRecord, credentials: ServerCredentials, name: string, root: string, path: string, readOnly: boolean, present: boolean): Promise<LinuxSambaShareState>;
}

export interface LinuxStorageInventory {
  supported: boolean;
  mounts: Array<{ device: string; mountpoint: string; fstype: string; options: string }>;
  fstab: Array<{ spec: string; file: string; vfstype: string; options: string }>;
  lvm: {
    available: boolean;
    pvs: Array<{ name: string; vg: string | null; sizeBytes: number | null; freeBytes: number | null }>;
    vgs: Array<{ name: string; sizeBytes: number | null; freeBytes: number | null; pvCount: number | null }>;
    lvs: Array<{ name: string; vg: string; sizeBytes: number | null; attr: string | null; snapshot: boolean }>;
  };
}

export interface LinuxLvmLvState {
  available: boolean;
  present: boolean;
  sizeBytes: number | null;
}

export interface LinuxFstabState {
  available: boolean;
  present: boolean;
  mounted: boolean;
  device: string | null;
  mountpoint: string | null;
  fstype: string | null;
  options: string | null;
}

export interface LinuxMkfsState {
  available: boolean;
  exists: boolean;
  mounted: boolean;
  fstype: string | null;
}

export interface LinuxFsState {
  available: boolean;
  exists: boolean;
  mounted: boolean;
  fstype: string | null;
  device: string | null;
  deviceBytes: number | null;
  fsBytes: number | null;
}

export interface LinuxStorageConnector {
  getLinuxStorageInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxStorageInventory>;
  getLinuxLvmLvState(server: ServerRecord, credentials: ServerCredentials, vg: string, lv: string): Promise<LinuxLvmLvState>;
  createLinuxLvmLv(server: ServerRecord, credentials: ServerCredentials, vg: string, lv: string, sizeMb: number): Promise<LinuxLvmLvState>;
  removeLinuxLvmLv(server: ServerRecord, credentials: ServerCredentials, vg: string, lv: string): Promise<LinuxLvmLvState>;
  getLinuxLvmSnapshotState(server: ServerRecord, credentials: ServerCredentials, vg: string, snapshot: string): Promise<LinuxLvmLvState>;
  createLinuxLvmSnapshot(server: ServerRecord, credentials: ServerCredentials, vg: string, lv: string, snapshot: string, sizeMb: number): Promise<LinuxLvmLvState>;
  removeLinuxLvmSnapshot(server: ServerRecord, credentials: ServerCredentials, vg: string, snapshot: string): Promise<LinuxLvmLvState>;
  getLinuxFstabState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxFstabState>;
  setLinuxFstab(server: ServerRecord, credentials: ServerCredentials, name: string, input: { device: string; mountpoint: string; fstype: string; options: string } | null): Promise<LinuxFstabState>;
  getLinuxMkfsState(server: ServerRecord, credentials: ServerCredentials, device: string): Promise<LinuxMkfsState>;
  runLinuxMkfs(server: ServerRecord, credentials: ServerCredentials, device: string, fstype: string, label: string | null): Promise<LinuxMkfsState>;
  getLinuxFsState(server: ServerRecord, credentials: ServerCredentials, mountpoint: string): Promise<LinuxFsState>;
  expandLinuxFilesystem(server: ServerRecord, credentials: ServerCredentials, mountpoint: string): Promise<LinuxFsState>;
}

export interface LinuxNetworkInventory {
  supported: boolean;
  links: Array<{ name: string; state: string | null; mac: string | null; kind: string }>;
  addresses: Array<{ interface: string; address: string; cidr: number }>;
  routes: string[];
  dns: { servers: string[]; search: string[] };
  providers: { netplan: boolean; networkManager: boolean; networkd: boolean; ifupdown: boolean };
}

export interface LinuxNetworkDnsState {
  available: boolean;
  present: boolean;
  content: string | null;
}

export interface LinuxNetworkRouteState {
  available: boolean;
  present: boolean;
  content: string | null;
}

export interface LinuxNetplanState {
  available: boolean;
  present: boolean;
  pending: boolean;
  content: string | null;
}

export type LinuxNetworkTopologyKind = "vlan" | "bridge" | "bond";
export type LinuxNetworkTopologyProvider = "networkmanager" | "ifcfg" | "ifupdown";
export interface LinuxNetworkTopologyState {
  available: boolean;
  exists: boolean;
  provider: LinuxNetworkTopologyProvider | null;
}
export interface LinuxNetworkTopologyInput {
  kind: LinuxNetworkTopologyKind;
  name: string;
  enabled: boolean;
  parent?: string;
  vlanId?: number;
}

export interface LinuxNetworkConnector {
  getLinuxNetworkInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxNetworkInventory>;
  getLinuxNetworkTopologyState(server: ServerRecord, credentials: ServerCredentials, kind: LinuxNetworkTopologyKind, name: string): Promise<LinuxNetworkTopologyState>;
  setLinuxNetworkTopology(server: ServerRecord, credentials: ServerCredentials, input: LinuxNetworkTopologyInput): Promise<LinuxNetworkTopologyState>;
  getLinuxNetplanState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxNetplanState>;
  applyLinuxNetplan(server: ServerRecord, credentials: ServerCredentials, name: string, yaml: string, delaySeconds: number): Promise<LinuxNetplanState>;
  confirmLinuxNetplan(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxNetplanState>;
  getLinuxNetworkDnsState(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxNetworkDnsState>;
  setLinuxNetworkDns(server: ServerRecord, credentials: ServerCredentials, content: string | null): Promise<LinuxNetworkDnsState>;
  getLinuxNetworkRouteState(server: ServerRecord, credentials: ServerCredentials, destination: string): Promise<LinuxNetworkRouteState>;
  setLinuxNetworkRoute(server: ServerRecord, credentials: ServerCredentials, destination: string, gateway: string, device: string | null): Promise<LinuxNetworkRouteState>;
  removeLinuxNetworkRoute(server: ServerRecord, credentials: ServerCredentials, destination: string): Promise<LinuxNetworkRouteState>;
  restoreLinuxNetworkRoute(server: ServerRecord, credentials: ServerCredentials, destination: string, content: string): Promise<LinuxNetworkRouteState>;
}

export interface LinuxLogInventory {
  supported: boolean;
  journald: { available: boolean; active: boolean; diskUsage: string | null; storage: string | null; systemMaxUse: string | null; maxRetention: string | null };
  rsyslog: { available: boolean; active: boolean; configPresent: boolean };
  files: Array<{ path: string; exists: boolean; sizeBytes: number | null; modifiedAt: string | null }>;
}

export interface LinuxJournaldRetentionState {
  available: boolean;
  present: boolean;
  content: string | null;
}

export interface LinuxLogsConnector {
  getLinuxJournaldRetentionState(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxJournaldRetentionState>;
  setLinuxJournaldRetention(server: ServerRecord, credentials: ServerCredentials, content: string | null): Promise<LinuxJournaldRetentionState>;
}

export interface LinuxBackupInventory {
  supported: boolean;
  available: boolean;
  directory: string;
  backups: Array<{ name: string; path: string; sizeBytes: number | null; modifiedAt: string | null; sha256: string | null; valid: boolean }>;
}

export interface LinuxBackupState {
  available: boolean;
  name: string;
  present: boolean;
  sizeBytes: number | null;
  sha256: string | null;
}

export interface LinuxBackupConnector {
  getLinuxBackupInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxBackupInventory>;
  getLinuxBackupState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxBackupState>;
  createLinuxBackup(server: ServerRecord, credentials: ServerCredentials, name: string, profile: "configs" | "web"): Promise<LinuxBackupState>;
  removeLinuxBackup(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxBackupState>;
  verifyLinuxBackup(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxBackupState>;
  restoreLinuxBackup(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxBackupState>;
}

export interface LinuxHardeningInventory {
  supported: boolean;
  uidZeroUsers: string[];
  sudoersFiles: string[];
  ssh: {
    permitRootLogin: string | null;
    passwordAuthentication: string | null;
    pubkeyAuthentication: string | null;
    x11Forwarding: string | null;
    maxAuthTries: string | null;
    permitEmptyPasswords: string | null;
  };
  suidFiles: string[];
  pamServices: string[];
  loginDefs: { umask: string | null; passMaxDays: string | null; passMinDays: string | null; passWarnAge: string | null; encryptMethod: string | null };
  fileModes: Array<{ path: string; mode: string; owner: string; group: string }>;
  securityServices: { fail2ban: boolean; auditd: boolean; apparmor: boolean; selinux: boolean; ufw: boolean };
}

export type LinuxAppServiceName = "php-fpm" | "postgresql" | "mysql" | "mariadb" | "redis-server";

export interface LinuxAppServiceState {
  service: LinuxAppServiceName;
  installed: boolean;
  unit: string | null;
  active: boolean;
  version: string | null;
}

export interface LinuxAppsInventory {
  supported: boolean;
  services: LinuxAppServiceState[];
}

export interface LinuxAppsConnector {
  getLinuxAppsInventory(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxAppsInventory>;
  reloadLinuxAppService(server: ServerRecord, credentials: ServerCredentials, service: LinuxAppServiceName, action: "reload" | "restart"): Promise<LinuxAppServiceState>;
}

export interface LinuxTlsListener {
  address: string | null;
  port: number;
  process: string | null;
}

export interface LinuxTlsInventory {
  supported: boolean;
  certificates: CertificateInfo[];
  listeners: LinuxTlsListener[];
}

export interface LinuxTlsCertificateState {
  available: boolean;
  present: boolean;
  sha256: string | null;
}

export interface LinuxTlsConnector {
  getLinuxTlsCertificateState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxTlsCertificateState>;
  deployLinuxTlsCertificate(server: ServerRecord, credentials: ServerCredentials, name: string, certificate: string, privateKey: string): Promise<LinuxTlsCertificateState>;
  restoreLinuxTlsCertificate(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxTlsCertificateState>;
}

export interface LinuxSystemInventory {
  supported: boolean;
  system: {
    hostname: string | null;
    osId: string | null;
    osVersion: string | null;
    osPretty: string | null;
    kernel: string | null;
    architecture: string | null;
    virtualization: string | null;
    bootTime: string | null;
    uptime: string | null;
    timezone: string | null;
    locale: string | null;
    packageManagers: string[];
    initSystem: string | null;
  };
  resources: {
    cpuModel: string | null;
    cpuCount: number | null;
    loadAverage: string | null;
    memoryTotalKb: number | null;
    memoryAvailableKb: number | null;
    swapTotalKb: number | null;
    swapFreeKb: number | null;
  };
  systemd: { failedUnits: string[]; timers: string[]; sockets: string[] };
  storage: {
    blockDevices: Array<{ name: string; size: string | null; type: string | null; mountpoint: string | null; fstype: string | null }>;
    lvm: { pvs: string[]; vgs: string[]; lvs: string[] };
    raid: string[];
    smartAvailable: boolean;
    inodes: Array<{ filesystem: string; inodes: number | null; used: number | null; usePercent: string | null }>;
  };
  network: {
    links: Array<{ name: string; state: string | null; mtu: number | null; mac: string | null }>;
    defaultRoute: string | null;
    firewallBackends: string[];
  };
  security: {
    selinux: { available: boolean; mode: string | null };
    apparmor: { available: boolean; enabled: boolean | null };
    uidZeroUsers: string[];
    sudoGroupMembers: string[];
    activeSessions: string[];
    lastLogins: string[];
  };
  packages: { kernelPackages: string[] };
  containers: Array<{ name: string; version: string | null; active: boolean | null }>;
}

export interface LinuxWebInventory {
  supported: boolean;
  services: LinuxWebServiceState[];
  sites: Array<{ webServer: LinuxWebSiteServer; siteName: string; available: boolean; enabled: boolean }>;
}

export interface WindowsServiceState {
  serviceName: string;
  status: string;
  startMode: string;
}

export type WindowsServiceAction = "start" | "stop" | "restart";
export type WindowsServiceStartupType = "automatic" | "manual" | "disabled";

export interface FirewallRuleSnapshot {
  name: string;
  enabled: boolean;
  direction: string | null;
  action: string | null;
  profile: string | null;
  protocol: string | null;
  localPort: string | null;
  remoteAddress: string | null;
  program: string | null;
  service: string | null;
  description: string | null;
}

export interface FirewallRuleCreateRequest {
  ruleName: string;
  direction: "inbound" | "outbound";
  action: "allow" | "block";
  protocol: "tcp" | "udp" | "icmpv4";
  localPort?: string;
  profile: "any" | "domain" | "private" | "public";
}

export interface LocalGroupMemberState {
  groupSid: string;
  member: string;
  present: boolean;
}

export interface LocalUserEnabledState {
  userName: string;
  enabled: boolean;
}

export interface WindowsLocalUserState {
  userName: string;
  exists: boolean;
  enabled: boolean | null;
  description: string | null;
}

export interface WindowsProcessState {
  pid: number;
  name: string | null;
  exists: boolean;
}

export interface WindowsUpdateStatusEntry {
  kb: string;
  title: string | null;
  pending: boolean;
  installed: boolean;
}

export interface WindowsUpdateStatus {
  updates: WindowsUpdateStatusEntry[];
}

export interface WindowsUpdateInstallResult {
  installed: string[];
  rebootRequired: boolean;
}

export type WindowsUpdateSeverity = "critical" | "important" | "moderate" | "low" | "unspecified";

export type WindowsUpdateCategoryKey = "security" | "critical" | "definition";

export interface WindowsUpdateComplianceUpdate {
  kb: string | null;
  title: string;
  categories: string[];
  categoryIds: string[];
  severity: string | null;
  severityKey: WindowsUpdateSeverity;
  requiresReboot: boolean;
  isDownloaded: boolean;
  eulaAccepted: boolean;
  sizeBytes: number | null;
}

export interface WindowsUpdateHistoryEntry {
  title: string;
  date: string | null;
  operation: string | null;
  resultCode: string | null;
  kb: string | null;
}

export interface WindowsUpdateCompliance {
  supported: boolean;
  pending: WindowsUpdateComplianceUpdate[];
  history: WindowsUpdateHistoryEntry[];
  rebootRequired: boolean;
  truncated: boolean;
  lastSearchAt: string | null;
}

export interface RdpEnabledState {
  enabled: boolean;
}

export interface IisSiteState {
  siteName: string;
  state: string;
}

export interface IisAppPoolState {
  appPoolName: string;
  state: string;
}

export type IisResourceState = "started" | "stopped";

export interface WindowsServiceConnector {
  getWindowsServiceState(server: ServerRecord, credentials: ServerCredentials, serviceName: string): Promise<WindowsServiceState>;
  setWindowsServiceState(server: ServerRecord, credentials: ServerCredentials, serviceName: string, action: WindowsServiceAction): Promise<WindowsServiceState>;
  setWindowsServiceStartupType(server: ServerRecord, credentials: ServerCredentials, serviceName: string, startupType: WindowsServiceStartupType): Promise<WindowsServiceState>;
}

export interface WindowsFirewallConnector {
  firewallRuleExists(server: ServerRecord, credentials: ServerCredentials, ruleName: string): Promise<{ exists: boolean; count: number }>;
  getFirewallRuleSnapshot(server: ServerRecord, credentials: ServerCredentials, ruleName: string): Promise<FirewallRuleSnapshot>;
  createFirewallRule(server: ServerRecord, credentials: ServerCredentials, input: FirewallRuleCreateRequest): Promise<FirewallRuleState>;
  updateFirewallRule(server: ServerRecord, credentials: ServerCredentials, ruleName: string, changes: FirewallRuleUpdateRequest): Promise<FirewallRuleState>;
  deleteFirewallRule(server: ServerRecord, credentials: ServerCredentials, ruleName: string): Promise<void>;
  restoreFirewallRule(server: ServerRecord, credentials: ServerCredentials, snapshot: FirewallRuleSnapshot): Promise<FirewallRuleState>;
  getFirewallRuleState(server: ServerRecord, credentials: ServerCredentials, ruleName: string): Promise<FirewallRuleState>;
  setFirewallRuleEnabled(server: ServerRecord, credentials: ServerCredentials, ruleName: string, enabled: boolean): Promise<FirewallRuleState>;
  listWindowsFirewallProfiles(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsFirewallProfileState[]>;
  getWindowsFirewallProfileState(server: ServerRecord, credentials: ServerCredentials, profile: WindowsFirewallProfileName): Promise<WindowsFirewallProfileState>;
  setWindowsFirewallProfileEnabled(server: ServerRecord, credentials: ServerCredentials, profile: WindowsFirewallProfileName, enabled: boolean): Promise<WindowsFirewallProfileState>;
  setWindowsFirewallProfileDefaults(
    server: ServerRecord,
    credentials: ServerCredentials,
    profile: WindowsFirewallProfileName,
    defaults: { defaultInboundAction: "allow" | "block"; defaultOutboundAction: "allow" | "block" },
  ): Promise<WindowsFirewallProfileState>;
  setWindowsFirewallProfileLogging(
    server: ServerRecord,
    credentials: ServerCredentials,
    profile: WindowsFirewallProfileName,
    logging: { logBlocked: boolean; logAllowed: boolean; logMaxSizeKilobytes: number },
  ): Promise<WindowsFirewallProfileState>;
  getWindowsNetworkProfileState(server: ServerRecord, credentials: ServerCredentials, interfaceIndex: number): Promise<WindowsNetworkProfileState>;
  setWindowsNetworkProfileCategory(server: ServerRecord, credentials: ServerCredentials, interfaceIndex: number, category: "private" | "public"): Promise<WindowsNetworkProfileState>;
}

export interface WindowsScheduledTaskConnector {
  getScheduledTaskState(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<ScheduledTaskState>;
  setScheduledTaskEnabled(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string, enabled: boolean): Promise<ScheduledTaskState>;
  getScheduledTaskRunState(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<ScheduledTaskState>;
  runScheduledTask(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<ScheduledTaskState>;
  getScheduledTaskSnapshot(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<ScheduledTaskSnapshot>;
  registerScheduledTask(server: ServerRecord, credentials: ServerCredentials, definition: ScheduledTaskDefinition, force: boolean): Promise<ScheduledTaskState>;
  unregisterScheduledTask(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<void>;
  restoreScheduledTask(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string, xml: string): Promise<ScheduledTaskState>;
}

export interface WindowsIisConnector {
  getIisSiteState(server: ServerRecord, credentials: ServerCredentials, siteName: string): Promise<IisSiteState>;
  setIisSiteState(server: ServerRecord, credentials: ServerCredentials, siteName: string, state: IisResourceState): Promise<IisSiteState>;
  getIisAppPoolState(server: ServerRecord, credentials: ServerCredentials, appPoolName: string): Promise<IisAppPoolState>;
  setIisAppPoolState(server: ServerRecord, credentials: ServerCredentials, appPoolName: string, state: IisResourceState): Promise<IisAppPoolState>;
  recycleIisAppPool(server: ServerRecord, credentials: ServerCredentials, appPoolName: string): Promise<IisAppPoolState>;
  getIisBindingState(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { siteName: string; protocol: "http" | "https"; port: number; hostHeader: string | null },
  ): Promise<IisBindingState>;
  addIisBinding(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { siteName: string; protocol: "http" | "https"; port: number; hostHeader: string | null; certificateThumbprint: string | null },
  ): Promise<IisBindingState>;
  removeIisBinding(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { siteName: string; protocol: "http" | "https"; port: number; hostHeader: string | null },
  ): Promise<IisBindingState>;
  getIisAppPoolStartMode(server: ServerRecord, credentials: ServerCredentials, appPoolName: string): Promise<IisAppPoolStartModeState>;
  setIisAppPoolStartMode(server: ServerRecord, credentials: ServerCredentials, appPoolName: string, startMode: "ondemand" | "alwaysrunning"): Promise<IisAppPoolStartModeState>;
}

export interface WindowsIdentityConnector {
  getLocalGroupMemberState(server: ServerRecord, credentials: ServerCredentials, groupSid: string, member: string): Promise<LocalGroupMemberState>;
  setLocalGroupMember(server: ServerRecord, credentials: ServerCredentials, groupSid: string, member: string, present: boolean): Promise<LocalGroupMemberState>;
  getLocalUserEnabledState(server: ServerRecord, credentials: ServerCredentials, userName: string): Promise<LocalUserEnabledState>;
  setLocalUserEnabled(server: ServerRecord, credentials: ServerCredentials, userName: string, enabled: boolean): Promise<LocalUserEnabledState>;
  getWindowsLocalUserState(server: ServerRecord, credentials: ServerCredentials, userName: string): Promise<WindowsLocalUserState>;
  createWindowsLocalUser(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { userName: string; password: string; description: string | null },
  ): Promise<WindowsLocalUserState>;
  setWindowsLocalUserPassword(server: ServerRecord, credentials: ServerCredentials, userName: string, password: string): Promise<WindowsLocalUserState>;
  setWindowsLocalUserDescription(server: ServerRecord, credentials: ServerCredentials, userName: string, description: string): Promise<WindowsLocalUserState>;
  removeWindowsLocalUser(server: ServerRecord, credentials: ServerCredentials, userName: string): Promise<WindowsLocalUserState>;
  getRdpEnabledState(server: ServerRecord, credentials: ServerCredentials): Promise<RdpEnabledState>;
  setRdpEnabled(server: ServerRecord, credentials: ServerCredentials, enabled: boolean): Promise<RdpEnabledState>;
}

export interface WindowsProcessConnector {
  getWindowsProcessState(server: ServerRecord, credentials: ServerCredentials, pid: number): Promise<WindowsProcessState>;
  terminateWindowsProcess(server: ServerRecord, credentials: ServerCredentials, pid: number, expectedName: string): Promise<WindowsProcessState>;
}

export interface WindowsUpdateConnector {
  getWindowsUpdateStatus(server: ServerRecord, credentials: ServerCredentials, kbArticleIds: string[]): Promise<WindowsUpdateStatus>;
  installWindowsUpdates(server: ServerRecord, credentials: ServerCredentials, kbArticleIds: string[]): Promise<WindowsUpdateInstallResult>;
  getWindowsUpdateCompliance(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsUpdateCompliance>;
  installWindowsUpdatesByCategory(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { category: WindowsUpdateCategoryKey; maxUpdates: number },
  ): Promise<WindowsUpdateInstallResult>;
}

export type WindowsPowerAction = "restart" | "shutdown";

export interface ScheduledWindowsPowerState {
  scheduled: boolean;
  action: WindowsPowerAction | null;
  scheduledAt: string | null;
}

export interface WindowsPowerConnector {
  getScheduledPowerAction(server: ServerRecord, credentials: ServerCredentials): Promise<ScheduledWindowsPowerState>;
  schedulePowerAction(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { action: WindowsPowerAction; delaySeconds: number },
  ): Promise<ScheduledWindowsPowerState>;
  cancelScheduledPowerAction(server: ServerRecord, credentials: ServerCredentials): Promise<ScheduledWindowsPowerState>;
}

export type WindowsRegistrySetting = "clear_pagefile_at_shutdown" | "limit_blank_password_use" | "restrict_null_session_access";

export interface WindowsRegistryValueState {
  setting: WindowsRegistrySetting;
  exists: boolean;
  value: number | null;
}

export interface WindowsRegistryConnector {
  getWindowsRegistryValue(server: ServerRecord, credentials: ServerCredentials, setting: WindowsRegistrySetting): Promise<WindowsRegistryValueState>;
  setWindowsRegistryValue(
    server: ServerRecord,
    credentials: ServerCredentials,
    setting: WindowsRegistrySetting,
    state: { exists: boolean; value: number | null },
  ): Promise<WindowsRegistryValueState>;
}

export interface WindowsStorageConnector {
  getWindowsVolumeExtendState(server: ServerRecord, credentials: ServerCredentials, driveLetter: string): Promise<WindowsVolumeExtendState>;
  extendWindowsVolume(server: ServerRecord, credentials: ServerCredentials, driveLetter: string, sizeBytes: number): Promise<WindowsVolumeExtendState>;
  getWindowsVolumeCreationState(server: ServerRecord, credentials: ServerCredentials, diskNumber: number, driveLetter: string): Promise<WindowsVolumeCreationState>;
  createWindowsVolume(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { diskNumber: number; driveLetter: string; sizeBytes: number; fileSystem: "NTFS" | "ReFS" },
  ): Promise<WindowsVolumeCreationState>;
}

export interface WindowsRestorePointConnector {
  getWindowsRestorePointState(server: ServerRecord, credentials: ServerCredentials, description: string): Promise<WindowsRestorePointState>;
  createWindowsRestorePoint(server: ServerRecord, credentials: ServerCredentials, description: string): Promise<WindowsRestorePointState>;
}

export interface WindowsApprovedPowerShellConnector {
  runApprovedPowerShell(server: ServerRecord, credentials: ServerCredentials, request: ApprovedPowerShellRequest): Promise<ApprovedPowerShellResult>;
}

export interface WindowsCertificateConnector {
  getWindowsCertificateState(server: ServerRecord, credentials: ServerCredentials, thumbprint: string): Promise<WindowsCertificateState>;
  importWindowsCertificate(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { thumbprint: string; pfxBase64: string; password: string },
  ): Promise<WindowsCertificateState>;
  removeWindowsCertificate(server: ServerRecord, credentials: ServerCredentials, thumbprint: string): Promise<WindowsCertificateState>;
}

export interface LinuxSysctlConnector {
  getSysctlValue(server: ServerRecord, credentials: ServerCredentials, key: string): Promise<SysctlValueState>;
  setSysctlValue(server: ServerRecord, credentials: ServerCredentials, key: string, value: string): Promise<SysctlValueState>;
}

export interface SystemdUnitMaskedState {
  unitName: string;
  state: string;
  masked: boolean;
}

export interface LinuxSystemdConnector {
  getSystemdUnitEnabledState(server: ServerRecord, credentials: ServerCredentials, unitName: string): Promise<SystemdUnitEnabledState>;
  setSystemdUnitEnabled(server: ServerRecord, credentials: ServerCredentials, unitName: string, enabled: boolean): Promise<SystemdUnitEnabledState>;
  getSystemdUnitActiveState(server: ServerRecord, credentials: ServerCredentials, unitName: string): Promise<SystemdUnitActiveState>;
  setSystemdUnitActive(server: ServerRecord, credentials: ServerCredentials, unitName: string, action: SystemdUnitAction): Promise<SystemdUnitActiveState>;
  getSystemdUnitMaskedState(server: ServerRecord, credentials: ServerCredentials, unitName: string): Promise<SystemdUnitMaskedState>;
  setSystemdUnitMasked(server: ServerRecord, credentials: ServerCredentials, unitName: string, masked: boolean): Promise<SystemdUnitMaskedState>;
}

export interface LinuxKernelModuleState {
  moduleName: string;
  available: boolean;
  loaded: boolean;
}

export interface LinuxKernelConnector {
  getLinuxKernelModuleState(server: ServerRecord, credentials: ServerCredentials, moduleName: string): Promise<LinuxKernelModuleState>;
  setLinuxKernelModuleState(server: ServerRecord, credentials: ServerCredentials, moduleName: string, loaded: boolean): Promise<LinuxKernelModuleState>;
}

export interface LinuxCronJobState {
  name: string;
  available: boolean;
  present: boolean;
  content: string | null;
}

export interface LinuxCronConnector {
  getLinuxCronJobState(server: ServerRecord, credentials: ServerCredentials, name: string): Promise<LinuxCronJobState>;
  setLinuxCronJob(server: ServerRecord, credentials: ServerCredentials, name: string, input: { schedule: string; user: string; command: string }): Promise<LinuxCronJobState>;
  restoreLinuxCronJob(server: ServerRecord, credentials: ServerCredentials, name: string, content: string | null): Promise<LinuxCronJobState>;
}

export interface LinuxFirewallConnector {
  getLinuxFirewallPortState(server: ServerRecord, credentials: ServerCredentials, rule: LinuxFirewallPortRule): Promise<LinuxFirewallPortState>;
  setLinuxFirewallPortState(server: ServerRecord, credentials: ServerCredentials, rule: LinuxFirewallPortRule, present: boolean): Promise<LinuxFirewallPortState>;
}

export type LinuxRepositoryManager = "apt" | "dnf" | "yum" | "zypper";
export type LinuxRepositorySignatureStatus = "ok" | "disabled" | "missing-key";
export interface LinuxRepositoryEntry {
  id: string;
  manager: LinuxRepositoryManager;
  sourceFile: string;
  name: string;
  enabled: boolean;
  uri: string;
  suites: string[];
  components: string[];
  gpgCheck: boolean;
  keyReferences: string[];
  keyPresent: boolean | null;
  signatureStatus: LinuxRepositorySignatureStatus;
}
export interface LinuxRepositoriesInventory {
  supported: boolean;
  manager: LinuxRepositoryManager | null;
  repositories: LinuxRepositoryEntry[];
}
export interface LinuxRepositoryState {
  available: boolean;
  exists: boolean;
  enabled: boolean;
  id: string;
  file: string | null;
}

export type LinuxBootstrapProfile = "helpers" | "base";
export interface LinuxBootstrapState {
  available: boolean;
  applied: boolean;
  profile: LinuxBootstrapProfile;
  bundleHash: string | null;
  appliedHash: string | null;
  drift: string;
  sudoersFile: string | null;
  sudoersHash: string | null;
  backupId: string | null;
  conflicts: string[];
}

export interface LinuxPackageConnector {
  getLinuxBootstrapState(server: ServerRecord, credentials: ServerCredentials, profile: LinuxBootstrapProfile, user: string): Promise<LinuxBootstrapState>;
  applyLinuxBootstrapProfile(server: ServerRecord, credentials: ServerCredentials, profile: LinuxBootstrapProfile, user: string): Promise<LinuxBootstrapState>;
  rollbackLinuxBootstrapProfile(server: ServerRecord, credentials: ServerCredentials, profile: LinuxBootstrapProfile, user: string, previousBackupId: string | null): Promise<void>;
  getLinuxRepositoryState(server: ServerRecord, credentials: ServerCredentials, repositoryId: string): Promise<LinuxRepositoryState>;
  setLinuxRepositoryState(server: ServerRecord, credentials: ServerCredentials, repositoryId: string, enabled: boolean): Promise<LinuxRepositoryState>;
  getLinuxPackageState(server: ServerRecord, credentials: ServerCredentials, packageName: string): Promise<LinuxPackageState>;
  setLinuxPackageState(server: ServerRecord, credentials: ServerCredentials, packageName: string, installed: boolean): Promise<LinuxPackageState>;
  getLinuxSecurityUpdates(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSecurityUpdatesState>;
  applyLinuxSecurityUpdates(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxSecurityUpdatesState>;
  getLinuxPackageCacheState(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxPackageCacheState>;
  cleanLinuxPackageCache(server: ServerRecord, credentials: ServerCredentials): Promise<LinuxPackageCacheState>;
}

export interface LinuxAccessConnector {
  getLinuxUserState(server: ServerRecord, credentials: ServerCredentials, userName: string): Promise<LinuxUserState>;
  createLinuxUser(server: ServerRecord, credentials: ServerCredentials, input: { userName: string; shell: string; createHome: boolean }): Promise<LinuxUserState>;
  deleteLinuxUser(server: ServerRecord, credentials: ServerCredentials, userName: string, removeHome: boolean): Promise<LinuxUserState>;
  setLinuxUserLocked(server: ServerRecord, credentials: ServerCredentials, userName: string, locked: boolean): Promise<LinuxUserState>;
  setLinuxUserShell(server: ServerRecord, credentials: ServerCredentials, userName: string, shell: string): Promise<LinuxUserState>;
  getLinuxGroupState(server: ServerRecord, credentials: ServerCredentials, groupName: string): Promise<LinuxGroupState>;
  createLinuxGroup(server: ServerRecord, credentials: ServerCredentials, groupName: string): Promise<LinuxGroupState>;
  deleteLinuxGroup(server: ServerRecord, credentials: ServerCredentials, groupName: string): Promise<LinuxGroupState>;
  setLinuxGroupMember(server: ServerRecord, credentials: ServerCredentials, groupName: string, userName: string, member: boolean): Promise<LinuxGroupState>;
  getLinuxSshDirectiveState(server: ServerRecord, credentials: ServerCredentials, directive: string): Promise<LinuxSshDirectiveState>;
  setLinuxSshDropIn(server: ServerRecord, credentials: ServerCredentials, directive: string, content: string | null): Promise<LinuxSshDirectiveState>;
  getLinuxAuthorizedKeyState(server: ServerRecord, credentials: ServerCredentials, userName: string, publicKey: string): Promise<LinuxAuthorizedKeyState>;
  setLinuxAuthorizedKey(server: ServerRecord, credentials: ServerCredentials, userName: string, publicKey: string, present: boolean): Promise<LinuxAuthorizedKeyState>;
  getLinuxSudoersTemplateState(server: ServerRecord, credentials: ServerCredentials, template: string, groupName: string): Promise<LinuxSudoersTemplateState>;
  setLinuxSudoersTemplate(server: ServerRecord, credentials: ServerCredentials, template: string, groupName: string, present: boolean): Promise<LinuxSudoersTemplateState>;
}

export interface LinuxWebConnector {
  getLinuxWebServiceState(server: ServerRecord, credentials: ServerCredentials, service: LinuxWebServiceName): Promise<LinuxWebServiceState>;
  applyLinuxWebServiceAction(server: ServerRecord, credentials: ServerCredentials, service: LinuxWebServiceName, action: "reload" | "restart"): Promise<LinuxWebServiceState>;
  getLinuxWebSiteState(server: ServerRecord, credentials: ServerCredentials, webServer: LinuxWebSiteServer, siteName: string): Promise<LinuxWebSiteState>;
  setLinuxWebSiteEnabled(server: ServerRecord, credentials: ServerCredentials, webServer: LinuxWebSiteServer, siteName: string, enabled: boolean): Promise<LinuxWebSiteState>;
  createLinuxWebSite(server: ServerRecord, credentials: ServerCredentials, input: LinuxWebSiteCreateInput): Promise<LinuxWebSiteState>;
  removeLinuxWebSite(server: ServerRecord, credentials: ServerCredentials, webServer: LinuxWebSiteServer, siteName: string): Promise<LinuxWebSiteState>;
  prepareLinuxWebService(server: ServerRecord, credentials: ServerCredentials, service: LinuxWebServiceName, port: number): Promise<LinuxWebServiceState>;
}

export interface ServerAdminConnector {
  listFiles(server: ServerRecord, credentials: ServerCredentials): Promise<RemoteFileSummary[]>;
  downloadFile(server: ServerRecord, credentials: ServerCredentials, fileName: string): Promise<Buffer>;
  writeIndexFile(server: ServerRecord, credentials: ServerCredentials, content: Buffer): Promise<void>;
  runAdminCommand(server: ServerRecord, credentials: ServerCredentials, command: AdminCommandId): Promise<string>;
}

export interface TerminalHandle {
  write(data: string): void;
  resize(cols: number, rows: number): void;
  close(): void;
}

export interface ServerTerminalConnector {
  openTerminal(
    server: ServerRecord,
    credentials: ServerCredentials,
    onData: (data: string) => void,
    onClose: () => void,
  ): Promise<TerminalHandle>;
}

export interface ConnectorCapabilityMap {
  admin: ServerAdminConnector;
  diagnostics: ServerDiagnosticsConnector;
  files: ServerFilesConnector;
  inventory: ServerInventoryConnector;
  terminal: ServerTerminalConnector;
  "linux.sysctl": LinuxSysctlConnector;
  "linux.systemd": LinuxSystemdConnector;
  "linux.firewall": LinuxFirewallConnector;
  "linux.package": LinuxPackageConnector;
  "linux.access": LinuxAccessConnector;
  "linux.web": LinuxWebConnector;
  "linux.power": LinuxPowerConnector;
  "linux.security": LinuxSecurityConnector;
  "linux.files": LinuxFilesConnector;
  "linux.storage": LinuxStorageConnector;
  "linux.network": LinuxNetworkConnector;
  "linux.kernel": LinuxKernelConnector;
  "linux.cron": LinuxCronConnector;
  "linux.logs": LinuxLogsConnector;
  "linux.backup": LinuxBackupConnector;
  "linux.apps": LinuxAppsConnector;
  "linux.tls": LinuxTlsConnector;
  "windows.service": WindowsServiceConnector;
  "windows.firewall": WindowsFirewallConnector;
  "windows.scheduled_task": WindowsScheduledTaskConnector;
  "windows.iis": WindowsIisConnector;
  "windows.identity": WindowsIdentityConnector;
  "windows.process": WindowsProcessConnector;
  "windows.update": WindowsUpdateConnector;
  "windows.power": WindowsPowerConnector;
  "windows.registry": WindowsRegistryConnector;
  "windows.storage": WindowsStorageConnector;
  "windows.certificate": WindowsCertificateConnector;
  "windows.vss": WindowsRestorePointConnector;
  "windows.approved_powershell": WindowsApprovedPowerShellConnector;
}

export type CapabilityConnector<C extends ConnectorCapability> = ConnectorCapabilityMap[C];

export function connectorSupports(
  connector: { capabilities?: readonly ConnectorCapability[] } | null | undefined,
  capability: ConnectorCapability,
): boolean {
  return Array.isArray(connector?.capabilities) && connector.capabilities.includes(capability);
}

export type ConnectorRegistry = Record<ServerRecord["connector"], ServerConnector>;
