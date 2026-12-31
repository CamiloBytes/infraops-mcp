import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { test } from "node:test";
import bcrypt from "bcryptjs";
import session from "express-session";
import { attachOperationQueueStorage } from "./helpers/operation-queue-storage.mjs";
import { createInMemoryOperationLedger } from "./helpers/operation-ledger.mjs";

Object.assign(process.env, {
  NODE_ENV: "test",
  LOCAL_AUTH_ENABLED: "true",
  PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
});

const { createApp } = await import("../dist/app.js");
const { encryptSecret } = await import("../dist/crypto.js");
const { WinRmConnector } = await import("../dist/connectors/winrm-connector.js");
const { SshConnector } = await import("../dist/connectors/ssh-connector.js");

const password = "password123";
const passwordHash = await bcrypt.hash(password, 4);
const admin1 = { id: randomUUID(), email: "admin1@test.local", displayName: "Admin Uno", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const admin2 = { id: randomUUID(), email: "admin2@test.local", displayName: "Admin Dos", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const admin3 = { id: randomUUID(), email: "admin3@test.local", displayName: "Admin Tres", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const reader = { id: randomUUID(), email: "reader@test.local", displayName: "Lector", role: "reader", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const scopedAdmin = { id: randomUUID(), email: "scoped@test.local", displayName: "Admin Acotado", role: "admin", provider: "local", allowedServerIds: [], permissionOverrides: {} };
const rootUser = { id: randomUUID(), email: "root@test.local", displayName: "Root", role: "root", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const users = [admin1, admin2, admin3, reader, scopedAdmin, rootUser];

const windowsServer = {
  id: randomUUID(),
  name: "Windows Demo",
  host: "windows.example.test",
  os: "windows",
  connector: "winrm",
  port: 5986,
  location: "on_premise",
  tags: [],
  fileRoots: [],
  credentialConfigured: true,
  credentialCiphertext: encryptSecret(JSON.stringify({ username: "fixture", password: "fixture-secret" })),
  createdAt: "2026-12-27T00:00:00.000Z",
};
const linuxServer = {
  ...windowsServer,
  id: randomUUID(),
  name: "Linux Demo",
  host: "linux.example.test",
  os: "linux",
  connector: "ssh",
  port: 22,
};
const servers = [windowsServer, linuxServer];
const audits = [];
const operations = new Map();
const windows = [];

function publicServer(server) {
  const { credentialCiphertext: _ciphertext, ...record } = server;
  return record;
}

function applyOperationFilter(operation, filter) {
  if (filter.requestedBy && operation.requestedBy !== filter.requestedBy) return false;
  if (filter.allowedServerIds !== null && filter.allowedServerIds !== undefined && !filter.allowedServerIds.includes(operation.serverId)) return false;
  return true;
}

const repository = {
  async getLocalUserCredentials(email) {
    const user = users.find((item) => item.email === email);
    return user ? { user, passwordHash } : null;
  },
  async getUserById(id) { return users.find((item) => item.id === id) ?? null; },
  async getServer(id) {
    const server = servers.find((item) => item.id === id);
    return server ? { ...server } : null;
  },
  async listServers(scope) {
    return servers.filter((server) => scope.allowedServerIds === null || scope.allowedServerIds.includes(server.id)).map(publicServer);
  },
  async addAudit(actorId, eventType, targetType, targetId, details) {
    audits.push({ actorId, eventType, targetType, targetId, details });
  },
  async createOperation(input) {
    const id = randomUUID();
    const operation = {
      id,
      operationId: input.operationId,
      serverId: input.serverId,
      serverName: servers.find((server) => server.id === input.serverId)?.name ?? "",
      paramsJson: JSON.stringify(input.params),
      planJson: JSON.stringify(input.plan),
      requestedBy: input.requestedBy.id,
      requestedByName: input.requestedBy.displayName,
      approvedBy: null,
      status: "pending",
      createdAt: new Date().toISOString(),
      finishedAt: null,
      result: null,
      justification: input.justification ?? null,
      ticket: input.ticket ?? null,
      attempts: 0,
      maxAttempts: 1,
      requiredApprovals: Math.max(1, Math.min(5, input.requiredApprovals ?? 1)),
      approvalCount: 0,
      approverIds: [],
      availableAt: new Date().toISOString(),
      lastError: null,
      lockedAt: null,
      workerId: null,
      breakGlass: input.breakGlass === true,
    };
    operations.set(id, operation);
    return structuredClone(operation);
  },
  async listOperationWindows() {
    return windows.map((window) => structuredClone(window));
  },
  async createOperationWindow(input) {
    const window = {
      id: randomUUID(),
      name: input.name,
      kind: input.kind,
      serverId: input.serverId,
      serverName: input.serverId ? servers.find((server) => server.id === input.serverId)?.name ?? null : null,
      startsAt: input.startsAt.toISOString(),
      endsAt: input.endsAt.toISOString(),
      createdAt: new Date().toISOString(),
    };
    windows.push(window);
    return structuredClone(window);
  },
  async deleteOperationWindow(id) {
    const index = windows.findIndex((window) => window.id === id);
    if (index < 0) return false;
    windows.splice(index, 1);
    return true;
  },
  async listOperations(filter) {
    return [...operations.values()].filter((operation) => applyOperationFilter(operation, filter)).map((operation) => structuredClone(operation));
  },
  async getOperation(id, filter) {
    const operation = operations.get(id);
    return operation && applyOperationFilter(operation, filter) ? structuredClone(operation) : null;
  },
};
attachOperationQueueStorage(repository, operations);

function makeConnector() {
  const calls = [];
  let failNextFirewallSet = false;
  let failNextSystemdSet = false;
  let failNextSystemdActiveSet = false;
  let failNextServiceControl = false;
  let firewallEnabled = true;
  let sysctlValue = "60";
  let systemdState = "enabled";
  let systemdActive = true;
  let linuxFirewallBackend = "ufw";
  let linuxFirewallActive = true;
  let linuxFirewallRulePresent = false;
  let failNextLinuxFirewallSet = false;
  let linuxPackageManager = "apt";
  const linuxInstalledPackages = new Map([["jq", "1.7-1"]]);
  let linuxSecurityUpdates = [];
  let linuxPackageCachePopulated = true;
  let failNextLinuxPackageSet = false;
  let failNextLinuxSecurityApply = false;
  let linuxNextUid = 1002;
  const linuxUsers = new Map([
    ["operador_demo", { uid: 1001, gid: 1001, home: "/home/operador_demo", shell: "/bin/bash", locked: false, isSystem: false }],
  ]);
  const linuxGroups = new Map([
    ["equipo_demo", { gid: 1002, members: [], isSystem: false }],
  ]);
  const linuxAuthorizedKeys = new Map();
  const linuxSudoersTemplates = new Set();
  let linuxPowerState = { scheduled: false, action: null, scheduledAt: null };
  let failNextLinuxPowerSchedule = false;
  const linuxSecurityState = {
    selinux: { available: true, mode: "enforcing", policy: "targeted" },
    booleans: new Map([["httpd_can_network_connect", false]]),
    apparmor: { available: true, manageable: true, profiles: new Map([["docker-default", "enforce"]]) },
  };
  const linuxNetworkState = { dnsAvailable: true, dnsContent: null, routes: new Map(), netplan: new Map() };
  let systemdMasked = false;
  const kernelModules = new Map([["dummy", { available: true, loaded: false }]]);
  const cronJobs = new Map();
  let journaldRetention = null;
  const backups = new Map();
  let appServiceActive = true;
  let tlsCertificateHash = null;
  const linuxStorageState = {
    lv: new Map(), snapshots: new Map(), fstab: new Map(),
    mkfs: new Map([["/dev/sdb1", { fstype: "ext4", mounted: false }]]),
    fs: new Map([["/srv/demo", { mounted: true, fstype: "ext4", device: "/dev/sdb1", deviceBytes: 2000000000, fsBytes: 1000000000 }]]),
  };
  const linuxFsState = {
    acl: new Map([["/var/www/html/demo.txt", [{ type: "user", name: "www-data", permissions: "r--" }]]]),
    aclSnapshots: new Map(),
    quotas: new Map([["user:operador_demo:/", { available: true, exists: true, usedKb: 100, softKb: 0, hardKb: 0 }]]),
    nfsAvailable: true,
    nfs: new Map(),
    sambaAvailable: true,
    samba: new Map(),
  };
  const sshDefaultValues = {
    permitrootlogin: "prohibit-password",
    passwordauthentication: "yes",
    pubkeyauthentication: "yes",
    permitemptypasswords: "no",
    x11forwarding: "yes",
    maxauthtries: "6",
    clientaliveinterval: "0",
    clientalivecountmax: "3",
  };
  const linuxSshState = new Map();
  let linuxWebConfigTestOk = true;
  let linuxWebActive = true;
  let linuxWebInstalled = true;
  let failNextLinuxWebAction = false;
  const linuxWebSites = new Map([["nginx:default", { available: true, enabled: true }]]);
  let windowsServiceStatus = "running";
  let windowsServiceStartMode = "automatic";
  let failNextFirewallDelete = false;
  let failNextFirewallUpdate = false;
  let failNextScheduledRegister = false;
  const firewallRuleSnapshots = new Map();
  const scheduledTaskSnapshots = new Map();
  const windowsUpdateStates = new Map();
  let updateCompliance = { pending: [], history: [], rebootRequired: false, truncated: false, lastSearchAt: null };
  let localGroupMemberPresent = false;
  let localUserEnabled = true;
  let rdpEnabled = true;
  let iisSiteState = "started";
  let iisAppPoolState = "started";
  let iisAppPoolStartMode = "ondemand";
  const iisBindings = new Map();
  let failNextIisBindingRemove = false;
  let scheduledTaskEnabled = true;
  let windowsProcess = { pid: 4321, name: "notepad.exe", exists: true };
  let powerAction = null;
  let powerScheduledAt = null;
  let failNextPowerSchedule = false;
  let failNextFirewallProfileSet = false;
  let failNextLocalUserDescription = false;
  let failNextLocalUserCreateAfterCreate = false;
  let networkProfileCategory = "public";
  const localUsers = new Map([
    ["fixture", { userName: "fixture", exists: true, enabled: true, description: null }],
    ["operador", { userName: "operador", exists: true, enabled: true, description: "Cuenta de prueba" }],
  ]);
  const localUserPasswords = new Map();
  let failNextVolumeExtend = false;
  let failNextCertificateImportAfterImport = false;
  const certificateStates = new Map();
  let volumeState = {
    driveLetter: "D",
    exists: true,
    sizeBytes: 10 * 1024 ** 3,
    maxSupportedBytes: 50 * 1024 ** 3,
    fileSystem: "NTFS",
    partitionNumber: 2,
  };
  const firewallProfiles = new Map([
    ["domain", { profile: "domain", enabled: true, defaultInboundAction: "block", defaultOutboundAction: "allow", logBlocked: true, logAllowed: false, logFileName: "C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log", logMaxSizeKilobytes: 4096 }],
    ["private", { profile: "private", enabled: true, defaultInboundAction: "block", defaultOutboundAction: "allow", logBlocked: false, logAllowed: false, logFileName: "C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log", logMaxSizeKilobytes: 4096 }],
    ["public", { profile: "public", enabled: true, defaultInboundAction: "block", defaultOutboundAction: "allow", logBlocked: false, logAllowed: false, logFileName: "C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log", logMaxSizeKilobytes: 4096 }],
  ]);
  const registryValues = new Map([["limit_blank_password_use", 1]]);
  let failNextRegistrySet = false;
  return {
    capabilities: [
      "windows.service", "windows.firewall", "windows.scheduled_task", "windows.iis",
      "windows.identity", "windows.process", "windows.update", "windows.power", "windows.registry", "windows.storage", "windows.certificate", "linux.sysctl", "linux.systemd", "linux.firewall", "linux.package", "linux.access", "linux.web", "linux.power", "linux.security", "linux.files", "linux.storage", "linux.network", "linux.kernel", "linux.cron", "linux.logs", "linux.backup", "linux.apps", "linux.tls",
    ],
    calls,
    failNextPowerSchedule(value) { failNextPowerSchedule = value; },
    failNextFirewallProfileSet(value) { failNextFirewallProfileSet = value; },
    failNextLocalUserDescription(value) { failNextLocalUserDescription = value; },
    failNextLocalUserCreateAfterCreate(value) { failNextLocalUserCreateAfterCreate = value; },
    setNetworkProfileCategory(value) { networkProfileCategory = value; },
    setVolumeState(value) { volumeState = structuredClone(value); },
    failNextVolumeExtend(value) { failNextVolumeExtend = value; },
    failNextCertificateImportAfterImport(value) { failNextCertificateImportAfterImport = value; },
    failNextIisBindingRemove(value) { failNextIisBindingRemove = value; },
    failNextRegistrySet(value) { failNextRegistrySet = value; },
    resetPowerSchedule() { powerAction = null; powerScheduledAt = null; },
    failNextFirewallSet(value) { failNextFirewallSet = value; },
    failNextSystemdSet(value) { failNextSystemdSet = value; },
    failNextSystemdActiveSet(value) { failNextSystemdActiveSet = value; },
    setLinuxFirewallState(value) {
      if (value.backend !== undefined) linuxFirewallBackend = value.backend;
      if (value.active !== undefined) linuxFirewallActive = value.active;
      if (value.present !== undefined) linuxFirewallRulePresent = value.present;
    },
    failNextLinuxFirewallSet(value) { failNextLinuxFirewallSet = value; },
    setLinuxPackageManagerForTest(value) { linuxPackageManager = value; },
    setLinuxSecurityUpdatesForTest(value) { linuxSecurityUpdates = structuredClone(value); },
    setLinuxPackageCachePopulated(value) { linuxPackageCachePopulated = value; },
    failNextLinuxPackageSet(value) { failNextLinuxPackageSet = value; },
    failNextLinuxSecurityApply(value) { failNextLinuxSecurityApply = value; },
    setLinuxWebConfigTestOk(value) { linuxWebConfigTestOk = value; },
    setLinuxWebActive(value) { linuxWebActive = value; },
    setLinuxWebInstalled(value) { linuxWebInstalled = value; },
    failNextLinuxWebAction(value) { failNextLinuxWebAction = value; },
    setLinuxPowerState(value) { linuxPowerState = { ...value }; },
    failNextLinuxPowerSchedule(value) { failNextLinuxPowerSchedule = value; },
    setLinuxSecurityState({ selinuxAvailable, selinuxMode, apparmorAvailable, apparmorManageable }) {
      if (selinuxAvailable !== undefined) {
        linuxSecurityState.selinux.available = selinuxAvailable;
        if (!selinuxAvailable) linuxSecurityState.selinux.mode = null;
      }
      if (selinuxMode !== undefined) linuxSecurityState.selinux.mode = selinuxMode;
      if (apparmorAvailable !== undefined) linuxSecurityState.apparmor.available = apparmorAvailable;
      if (apparmorManageable !== undefined) linuxSecurityState.apparmor.manageable = apparmorManageable;
    },
    failNextServiceControl(value) { failNextServiceControl = value; },
    failNextFirewallDelete(value) { failNextFirewallDelete = value; },
    failNextFirewallUpdate(value) { failNextFirewallUpdate = value; },
    failNextScheduledRegister(value) { failNextScheduledRegister = value; },
    setScheduledTaskEnabledState(value) { scheduledTaskEnabled = value; },
    setWindowsProcessState(value) { windowsProcess = value ? { ...value } : null; },
    setWindowsUpdates(entries) {
      windowsUpdateStates.clear();
      for (const entry of entries) windowsUpdateStates.set(entry.kb.toUpperCase(), { ...entry, kb: entry.kb.toUpperCase() });
    },
    setWindowsUpdateCompliance(value) { updateCompliance = structuredClone(value); },
    async checkConnection() {},
    async health() { return {}; },
    async listServices() { return []; },
    async changeService() { return "ok"; },
    async getWindowsServiceState(_server, _credentials, serviceName) {
      calls.push(["getWindowsServiceState", serviceName]);
      return { serviceName, status: windowsServiceStatus, startMode: windowsServiceStartMode };
    },
    async setWindowsServiceState(_server, _credentials, serviceName, action) {
      calls.push(["setWindowsServiceState", serviceName, action]);
      if (failNextServiceControl) {
        failNextServiceControl = false;
        throw new Error("fallo de servicio de prueba");
      }
      if (action === "stop") windowsServiceStatus = "stopped";
      if (action === "start" || action === "restart") windowsServiceStatus = "running";
      return { serviceName, status: windowsServiceStatus, startMode: windowsServiceStartMode };
    },
    async setWindowsServiceStartupType(_server, _credentials, serviceName, startupType) {
      calls.push(["setWindowsServiceStartupType", serviceName, startupType]);
      windowsServiceStartMode = startupType;
      return { serviceName, status: windowsServiceStatus, startMode: windowsServiceStartMode };
    },
    async firewallRuleExists(_server, _credentials, ruleName) {
      calls.push(["firewallRuleExists", ruleName]);
      const exists = firewallRuleSnapshots.has(ruleName);
      return { exists, count: exists ? 1 : 0 };
    },
    async getFirewallRuleSnapshot(_server, _credentials, ruleName) {
      calls.push(["getFirewallRuleSnapshot", ruleName]);
      const snapshot = firewallRuleSnapshots.get(ruleName) ?? {
        name: ruleName,
        enabled: firewallEnabled,
        profile: "Any",
        direction: "Inbound",
        action: "Allow",
        protocol: "TCP",
        localPort: "8443",
        remoteAddress: "Any",
        program: "Any",
        service: "Any",
        description: "",
      };
      return structuredClone(snapshot);
    },
    async createFirewallRule(_server, _credentials, input) {
      calls.push(["createFirewallRule", input.ruleName, input.direction, input.action, input.protocol, input.localPort, input.profile]);
      const snapshot = {
        name: input.ruleName,
        enabled: true,
        profile: input.profile,
        direction: input.direction,
        action: input.action,
        protocol: input.protocol,
        localPort: input.localPort ?? null,
        remoteAddress: "Any",
        program: "Any",
        service: "Any",
        description: "",
      };
      firewallRuleSnapshots.set(input.ruleName, snapshot);
      return { name: input.ruleName, enabled: true, profile: input.profile, direction: input.direction, action: input.action };
    },
    async updateFirewallRule(_server, _credentials, ruleName, changes) {
      calls.push(["updateFirewallRule", ruleName, changes.action, changes.profile]);
      if (failNextFirewallUpdate) {
        failNextFirewallUpdate = false;
        throw new Error("fallo al actualizar regla de prueba");
      }
      const snapshot = firewallRuleSnapshots.get(ruleName);
      if (!snapshot) throw new Error("Regla de firewall no encontrada");
      if (changes.action !== undefined) snapshot.action = changes.action;
      if (changes.profile !== undefined) snapshot.profile = changes.profile;
      return { name: snapshot.name, enabled: snapshot.enabled, profile: snapshot.profile, direction: snapshot.direction, action: snapshot.action };
    },
    async deleteFirewallRule(_server, _credentials, ruleName) {
      calls.push(["deleteFirewallRule", ruleName]);
      if (failNextFirewallDelete) {
        failNextFirewallDelete = false;
        throw new Error("fallo al eliminar regla de prueba");
      }
      firewallRuleSnapshots.delete(ruleName);
    },
    async restoreFirewallRule(_server, _credentials, snapshot) {
      calls.push(["restoreFirewallRule", snapshot.name]);
      firewallRuleSnapshots.set(snapshot.name, structuredClone(snapshot));
      return { name: snapshot.name, enabled: snapshot.enabled, profile: snapshot.profile, direction: snapshot.direction, action: snapshot.action };
    },
    async getLocalGroupMemberState(_server, _credentials, groupSid, member) {
      calls.push(["getLocalGroupMemberState", groupSid, member]);
      return { groupSid, member, present: localGroupMemberPresent };
    },
    async setLocalGroupMember(_server, _credentials, groupSid, member, present) {
      calls.push(["setLocalGroupMember", groupSid, member, present]);
      localGroupMemberPresent = present;
      return { groupSid, member, present };
    },
    async getLocalUserEnabledState(_server, _credentials, userName) {
      calls.push(["getLocalUserEnabledState", userName]);
      return { userName, enabled: localUserEnabled };
    },
    async setLocalUserEnabled(_server, _credentials, userName, enabled) {
      calls.push(["setLocalUserEnabled", userName, enabled]);
      localUserEnabled = enabled;
      return { userName, enabled };
    },
    async getWindowsLocalUserState(_server, _credentials, userName) {
      calls.push(["getWindowsLocalUserState", userName]);
      const user = localUsers.get(userName);
      return user ? structuredClone(user) : { userName, exists: false, enabled: null, description: null };
    },
    async createWindowsLocalUser(_server, _credentials, input) {
      calls.push(["createWindowsLocalUser", input.userName, input.description]);
      if (localUsers.get(input.userName)?.exists) throw new Error("El usuario local ya existe");
      const user = { userName: input.userName, exists: true, enabled: true, description: input.description ?? null };
      localUsers.set(input.userName, user);
      localUserPasswords.set(input.userName, input.password);
      if (failNextLocalUserCreateAfterCreate) {
        failNextLocalUserCreateAfterCreate = false;
        throw new Error("fallo posterior a la creación de prueba");
      }
      return structuredClone(user);
    },
    async setWindowsLocalUserPassword(_server, _credentials, userName, password) {
      calls.push(["setWindowsLocalUserPassword", userName]);
      const user = localUsers.get(userName);
      if (!user?.exists) throw new Error("El usuario local no existe");
      localUserPasswords.set(userName, password);
      return structuredClone(user);
    },
    async setWindowsLocalUserDescription(_server, _credentials, userName, description) {
      calls.push(["setWindowsLocalUserDescription", userName, description]);
      if (failNextLocalUserDescription) {
        failNextLocalUserDescription = false;
        throw new Error("fallo de descripción de prueba");
      }
      const user = localUsers.get(userName);
      if (!user?.exists) throw new Error("El usuario local no existe");
      user.description = description === "" ? null : description;
      return structuredClone(user);
    },
    async removeWindowsLocalUser(_server, _credentials, userName) {
      calls.push(["removeWindowsLocalUser", userName]);
      const user = localUsers.get(userName);
      if (user?.exists) localUsers.set(userName, { userName, exists: false, enabled: null, description: null });
      return { userName, exists: false, enabled: null, description: null };
    },
    async getWindowsVolumeExtendState(_server, _credentials, driveLetter) {
      calls.push(["getWindowsVolumeExtendState", driveLetter]);
      return structuredClone({ ...volumeState, driveLetter });
    },
    async extendWindowsVolume(_server, _credentials, driveLetter, sizeBytes) {
      calls.push(["extendWindowsVolume", driveLetter, sizeBytes]);
      if (failNextVolumeExtend) {
        failNextVolumeExtend = false;
        throw new Error("fallo de extensión de volumen de prueba");
      }
      volumeState = { ...volumeState, driveLetter, sizeBytes };
      return structuredClone(volumeState);
    },
    async getWindowsCertificateState(_server, _credentials, thumbprint) {
      calls.push(["getWindowsCertificateState", thumbprint]);
      return structuredClone(certificateStates.get(thumbprint) ?? {
        store: "my",
        thumbprint,
        exists: false,
        subject: null,
        notAfter: null,
        hasPrivateKey: false,
      });
    },
    async importWindowsCertificate(_server, _credentials, input) {
      calls.push(["importWindowsCertificate", input.thumbprint]);
      if (certificateStates.get(input.thumbprint)?.exists) throw new Error("Ya existe un certificado con esa huella en LocalMachine\\My");
      const state = { store: "my", thumbprint: input.thumbprint, exists: true, subject: "CN=Server", notAfter: "2027-12-27T00:00:00.000Z", hasPrivateKey: true };
      certificateStates.set(input.thumbprint, state);
      if (failNextCertificateImportAfterImport) {
        failNextCertificateImportAfterImport = false;
        throw new Error("fallo posterior a la importación de certificado de prueba");
      }
      return structuredClone(state);
    },
    async removeWindowsCertificate(_server, _credentials, thumbprint) {
      calls.push(["removeWindowsCertificate", thumbprint]);
      const state = { store: "my", thumbprint, exists: false, subject: null, notAfter: null, hasPrivateKey: false };
      certificateStates.set(thumbprint, state);
      return structuredClone(state);
    },
    async getRdpEnabledState() {
      calls.push(["getRdpEnabledState"]);
      return { enabled: rdpEnabled };
    },
    async setRdpEnabled(_server, _credentials, enabled) {
      calls.push(["setRdpEnabled", enabled]);
      rdpEnabled = enabled;
      return { enabled: rdpEnabled };
    },
    async getIisSiteState(_server, _credentials, siteName) {
      calls.push(["getIisSiteState", siteName]);
      return { siteName, state: iisSiteState };
    },
    async setIisSiteState(_server, _credentials, siteName, state) {
      calls.push(["setIisSiteState", siteName, state]);
      iisSiteState = state;
      return { siteName, state: iisSiteState };
    },
    async getIisAppPoolState(_server, _credentials, appPoolName) {
      calls.push(["getIisAppPoolState", appPoolName]);
      return { appPoolName, state: iisAppPoolState };
    },
    async setIisAppPoolState(_server, _credentials, appPoolName, state) {
      calls.push(["setIisAppPoolState", appPoolName, state]);
      iisAppPoolState = state;
      return { appPoolName, state: iisAppPoolState };
    },
    async recycleIisAppPool(_server, _credentials, appPoolName) {
      calls.push(["recycleIisAppPool", appPoolName]);
      return { appPoolName, state: iisAppPoolState };
    },
    async getIisBindingState(_server, _credentials, input) {
      calls.push(["getIisBindingState", input.siteName, input.protocol, input.port, input.hostHeader ?? null]);
      const key = `${input.siteName}|${input.protocol}|${input.port}|${input.hostHeader ?? ""}`;
      const existing = iisBindings.get(key);
      return structuredClone(existing ?? { ...input, hostHeader: input.hostHeader ?? null, exists: false, certificateThumbprint: null });
    },
    async addIisBinding(_server, _credentials, input) {
      calls.push(["addIisBinding", input.siteName, input.protocol, input.port, input.hostHeader ?? null, input.certificateThumbprint ?? null]);
      const key = `${input.siteName}|${input.protocol}|${input.port}|${input.hostHeader ?? ""}`;
      if (iisBindings.get(key)?.exists) throw new Error("Ya existe un binding IIS con ese protocolo, puerto y host");
      const state = {
        siteName: input.siteName,
        protocol: input.protocol,
        port: input.port,
        hostHeader: input.hostHeader ?? null,
        exists: true,
        certificateThumbprint: input.certificateThumbprint ?? null,
      };
      iisBindings.set(key, state);
      return structuredClone(state);
    },
    async removeIisBinding(_server, _credentials, input) {
      calls.push(["removeIisBinding", input.siteName, input.protocol, input.port, input.hostHeader ?? null]);
      const key = `${input.siteName}|${input.protocol}|${input.port}|${input.hostHeader ?? ""}`;
      const current = iisBindings.get(key);
      if (!current?.exists) throw new Error("El binding IIS no existe");
      iisBindings.set(key, { ...current, exists: false, certificateThumbprint: null });
      if (failNextIisBindingRemove) {
        failNextIisBindingRemove = false;
        throw new Error("fallo posterior a la eliminación de binding de prueba");
      }
      return structuredClone(iisBindings.get(key));
    },
    async getIisAppPoolStartMode(_server, _credentials, appPoolName) {
      calls.push(["getIisAppPoolStartMode", appPoolName]);
      return { appPoolName, startMode: iisAppPoolStartMode };
    },
    async setIisAppPoolStartMode(_server, _credentials, appPoolName, startMode) {
      calls.push(["setIisAppPoolStartMode", appPoolName, startMode]);
      iisAppPoolStartMode = startMode;
      return { appPoolName, startMode: iisAppPoolStartMode };
    },
    async getFirewallRuleState(_server, _credentials, ruleName) {
      calls.push(["getFirewallRuleState", ruleName]);
      return { name: ruleName, enabled: firewallEnabled, profile: "Any", direction: "Inbound", action: "Allow" };
    },
    async setFirewallRuleEnabled(_server, _credentials, ruleName, enabled) {
      calls.push(["setFirewallRuleEnabled", ruleName, enabled]);
      if (failNextFirewallSet) {
        failNextFirewallSet = false;
        throw new Error("fallo remoto de prueba");
      }
      firewallEnabled = enabled;
      return { name: ruleName, enabled, profile: null, direction: null, action: null };
    },
    async listWindowsFirewallProfiles() {
      calls.push(["listWindowsFirewallProfiles"]);
      return [...firewallProfiles.values()].map((profile) => structuredClone(profile));
    },
    async getWindowsFirewallProfileState(_server, _credentials, profile) {
      calls.push(["getWindowsFirewallProfileState", profile]);
      return structuredClone(firewallProfiles.get(profile));
    },
    async setWindowsFirewallProfileEnabled(_server, _credentials, profile, enabled) {
      calls.push(["setWindowsFirewallProfileEnabled", profile, enabled]);
      if (failNextFirewallProfileSet) {
        failNextFirewallProfileSet = false;
        throw new Error("fallo de perfil de firewall de prueba");
      }
      const item = firewallProfiles.get(profile);
      item.enabled = enabled;
      return structuredClone(item);
    },
    async setWindowsFirewallProfileDefaults(_server, _credentials, profile, defaults) {
      calls.push(["setWindowsFirewallProfileDefaults", profile, defaults.defaultInboundAction, defaults.defaultOutboundAction]);
      const item = firewallProfiles.get(profile);
      item.defaultInboundAction = defaults.defaultInboundAction;
      item.defaultOutboundAction = defaults.defaultOutboundAction;
      return structuredClone(item);
    },
    async setWindowsFirewallProfileLogging(_server, _credentials, profile, logging) {
      calls.push(["setWindowsFirewallProfileLogging", profile, logging.logBlocked, logging.logAllowed, logging.logMaxSizeKilobytes]);
      const item = firewallProfiles.get(profile);
      item.logBlocked = logging.logBlocked;
      item.logAllowed = logging.logAllowed;
      item.logMaxSizeKilobytes = logging.logMaxSizeKilobytes;
      return structuredClone(item);
    },
    async getWindowsNetworkProfileState(_server, _credentials, interfaceIndex) {
      calls.push(["getWindowsNetworkProfileState", interfaceIndex]);
      return { interfaceIndex, name: "Ethernet", interfaceAlias: "Ethernet0", networkCategory: networkProfileCategory };
    },
    async setWindowsNetworkProfileCategory(_server, _credentials, interfaceIndex, category) {
      calls.push(["setWindowsNetworkProfileCategory", interfaceIndex, category]);
      networkProfileCategory = category;
      return { interfaceIndex, name: "Ethernet", interfaceAlias: "Ethernet0", networkCategory: networkProfileCategory };
    },
    async getScheduledTaskState(_server, _credentials, taskName, taskPath) {
      calls.push(["getScheduledTaskState", taskName, taskPath]);
      return { taskName, taskPath, state: scheduledTaskEnabled ? "Ready" : "Disabled", enabled: scheduledTaskEnabled };
    },
    async setScheduledTaskEnabled(_server, _credentials, taskName, taskPath, enabled) {
      calls.push(["setScheduledTaskEnabled", taskName, taskPath, enabled]);
      scheduledTaskEnabled = enabled;
      return { taskName, taskPath, state: enabled ? "Ready" : "Disabled", enabled };
    },
    async getScheduledTaskRunState(_server, _credentials, taskName, taskPath) {
      calls.push(["getScheduledTaskRunState", taskName, taskPath]);
      return { taskName, taskPath, state: scheduledTaskEnabled ? "Ready" : "Disabled", enabled: scheduledTaskEnabled };
    },
    async runScheduledTask(_server, _credentials, taskName, taskPath) {
      calls.push(["runScheduledTask", taskName, taskPath]);
      return { taskName, taskPath, state: "Ready", enabled: true };
    },
    async getScheduledTaskSnapshot(_server, _credentials, taskName, taskPath) {
      calls.push(["getScheduledTaskSnapshot", taskName, taskPath]);
      const key = `${taskPath}${taskName}`;
      return { exists: scheduledTaskSnapshots.has(key), xml: scheduledTaskSnapshots.get(key) ?? null };
    },
    async registerScheduledTask(_server, _credentials, definition, force) {
      calls.push(["registerScheduledTask", definition.taskName, definition.program, definition.triggerType, force]);
      const key = `${definition.taskPath}${definition.taskName}`;
      if (scheduledTaskSnapshots.has(key) && !force) throw new Error("La tarea programada ya existe");
      if (failNextScheduledRegister) {
        failNextScheduledRegister = false;
        throw new Error("fallo al registrar tarea de prueba");
      }
      const xml = `<Task><Actions><Exec><Command>${definition.program}</Command><Arguments>${definition.arguments ?? ""}</Arguments></Exec></Actions><Triggers>${definition.triggerType}${definition.startTime ? ` ${definition.startTime}` : ""}</Triggers></Task>`;
      scheduledTaskSnapshots.set(key, xml);
      return { taskName: definition.taskName, taskPath: definition.taskPath, state: "Ready", enabled: true };
    },
    async unregisterScheduledTask(_server, _credentials, taskName, taskPath) {
      calls.push(["unregisterScheduledTask", taskName, taskPath]);
      const key = `${taskPath}${taskName}`;
      if (!scheduledTaskSnapshots.has(key)) throw new Error("Tarea programada no encontrada");
      scheduledTaskSnapshots.delete(key);
    },
    async restoreScheduledTask(_server, _credentials, taskName, taskPath, xml) {
      calls.push(["restoreScheduledTask", taskName, taskPath]);
      scheduledTaskSnapshots.set(`${taskPath}${taskName}`, xml);
      return { taskName, taskPath, state: "Ready", enabled: true };
    },
    async getWindowsUpdateStatus(_server, _credentials, kbArticleIds) {
      calls.push(["getWindowsUpdateStatus", kbArticleIds.join(",")]);
      return {
        updates: kbArticleIds.map((kb) => windowsUpdateStates.get(kb.toUpperCase()) ?? { kb: kb.toUpperCase(), title: null, pending: false, installed: false }),
      };
    },
    async installWindowsUpdates(_server, _credentials, kbArticleIds) {
      calls.push(["installWindowsUpdates", kbArticleIds.join(",")]);
      for (const kb of kbArticleIds) {
        const current = windowsUpdateStates.get(kb.toUpperCase());
        windowsUpdateStates.set(kb.toUpperCase(), {
          kb: kb.toUpperCase(),
          title: current?.title ?? `Actualización ${kb.toUpperCase()}`,
          pending: false,
          installed: true,
        });
      }
      return { installed: kbArticleIds, rebootRequired: true };
    },
    async getWindowsUpdateCompliance() {
      calls.push(["getWindowsUpdateCompliance"]);
      return structuredClone(updateCompliance);
    },
    async installWindowsUpdatesByCategory(_server, _credentials, input) {
      calls.push(["installWindowsUpdatesByCategory", input.category, input.maxUpdates]);
      const categoryIds = {
        security: "0fa1201d-4330-4fa8-8ae9-b877473b6441",
        critical: "e6cf1350-c01b-414d-a61f-263d14d133b4",
        definition: "e0789628-ce08-4437-be74-2495b842f43b",
      };
      const categoryId = categoryIds[input.category];
      const matching = updateCompliance.pending.filter((update) => update.categoryIds.includes(categoryId));
      if (matching.length === 0) throw new Error("No hay actualizaciones pendientes para la categoría indicada");
      const selected = matching.slice(0, input.maxUpdates);
      updateCompliance.pending = updateCompliance.pending.filter((update) => !selected.includes(update));
      return { installed: selected.map((update) => update.kb ?? update.title), rebootRequired: true };
    },
    async getScheduledPowerAction() {
      calls.push(["getScheduledPowerAction"]);
      return { scheduled: powerAction !== null, action: powerAction, scheduledAt: powerScheduledAt };
    },
    async schedulePowerAction(_server, _credentials, input) {
      calls.push(["schedulePowerAction", input.action, input.delaySeconds]);
      if (failNextPowerSchedule) {
        failNextPowerSchedule = false;
        throw new Error("fallo al programar acción de energía");
      }
      powerAction = input.action;
      powerScheduledAt = "2026-12-27T01:00:00.000Z";
      return { scheduled: true, action: powerAction, scheduledAt: powerScheduledAt };
    },
    async cancelScheduledPowerAction() {
      calls.push(["cancelScheduledPowerAction"]);
      powerAction = null;
      powerScheduledAt = null;
      return { scheduled: false, action: null, scheduledAt: null };
    },
    async getWindowsRegistryValue(_server, _credentials, setting) {
      calls.push(["getWindowsRegistryValue", setting]);
      const exists = registryValues.has(setting);
      return { setting, exists, value: exists ? registryValues.get(setting) : null };
    },
    async setWindowsRegistryValue(_server, _credentials, setting, state) {
      calls.push(["setWindowsRegistryValue", setting, state.exists, state.value]);
      if (failNextRegistrySet) {
        failNextRegistrySet = false;
        throw new Error("fallo al cambiar valor de Registro de prueba");
      }
      if (state.exists) registryValues.set(setting, state.value);
      else registryValues.delete(setting);
      return { setting, exists: state.exists, value: state.exists ? state.value : null };
    },
    async getWindowsProcessState(_server, _credentials, pid) {
      calls.push(["getWindowsProcessState", pid]);
      if (!windowsProcess || windowsProcess.pid !== pid || !windowsProcess.exists) return { pid, name: null, exists: false };
      return { pid, name: windowsProcess.name, exists: true };
    },
    async terminateWindowsProcess(_server, _credentials, pid, expectedName) {
      calls.push(["terminateWindowsProcess", pid, expectedName]);
      if (!windowsProcess || windowsProcess.pid !== pid || !windowsProcess.exists || !windowsProcess.name || windowsProcess.name.toLowerCase() !== expectedName.toLowerCase()) {
        throw new Error("El proceso no coincide");
      }
      windowsProcess = { pid, name: null, exists: false };
      return { pid, name: null, exists: false };
    },
    async getSysctlValue(_server, _credentials, key) {
      calls.push(["getSysctlValue", key]);
      return { key, value: sysctlValue };
    },
    async setSysctlValue(_server, _credentials, key, value) {
      calls.push(["setSysctlValue", key, value]);
      sysctlValue = value;
      return { key, value };
    },
    async getSystemdUnitEnabledState(_server, _credentials, unitName) {
      calls.push(["getSystemdUnitEnabledState", unitName]);
      return { unitName, state: systemdState, enabled: systemdState === "enabled" };
    },
    async setSystemdUnitEnabled(_server, _credentials, unitName, enabled) {
      calls.push(["setSystemdUnitEnabled", unitName, enabled]);
      if (failNextSystemdSet) {
        failNextSystemdSet = false;
        throw new Error("fallo systemd de prueba");
      }
      systemdState = enabled ? "enabled" : "disabled";
      return { unitName, state: systemdState, enabled };
    },
    async getSystemdUnitActiveState(_server, _credentials, unitName) {
      calls.push(["getSystemdUnitActiveState", unitName]);
      return { unitName, state: systemdActive ? "active" : "inactive", active: systemdActive };
    },
    async setSystemdUnitActive(_server, _credentials, unitName, action) {
      calls.push(["setSystemdUnitActive", unitName, action]);
      if (failNextSystemdActiveSet) {
        failNextSystemdActiveSet = false;
        throw new Error("fallo systemd active de prueba");
      }
      if (action === "stop") systemdActive = false;
      if (action === "start") systemdActive = true;
      return { unitName, state: systemdActive ? "active" : "inactive", active: systemdActive };
    },
    async getLinuxFirewallPortState(_server, _credentials, rule) {
      calls.push(["getLinuxFirewallPortState", rule.port, rule.protocol]);
      return { ...rule, backend: linuxFirewallBackend, active: linuxFirewallActive, present: linuxFirewallRulePresent };
    },
    async setLinuxFirewallPortState(_server, _credentials, rule, present) {
      calls.push(["setLinuxFirewallPortState", rule.port, rule.protocol, present]);
      if (failNextLinuxFirewallSet) {
        failNextLinuxFirewallSet = false;
        throw new Error("fallo de firewall Linux de prueba");
      }
      linuxFirewallRulePresent = present;
      return { ...rule, backend: linuxFirewallBackend, active: linuxFirewallActive, present };
    },
    async getLinuxPackageState(_server, _credentials, packageName) {
      calls.push(["getLinuxPackageState", packageName]);
      const version = linuxInstalledPackages.get(packageName) ?? null;
      return { packageName, manager: linuxPackageManager, installed: version !== null, version };
    },
    async setLinuxPackageState(_server, _credentials, packageName, installed) {
      calls.push(["setLinuxPackageState", packageName, installed]);
      if (failNextLinuxPackageSet) {
        failNextLinuxPackageSet = false;
        throw new Error("fallo de paquetes Linux de prueba");
      }
      if (installed) linuxInstalledPackages.set(packageName, "1.0-test");
      else linuxInstalledPackages.delete(packageName);
      const version = linuxInstalledPackages.get(packageName) ?? null;
      return { packageName, manager: linuxPackageManager, installed: version !== null, version };
    },
    async getLinuxSecurityUpdates(_server, _credentials) {
      calls.push(["getLinuxSecurityUpdates"]);
      return { manager: linuxPackageManager, updates: structuredClone(linuxSecurityUpdates) };
    },
    async applyLinuxSecurityUpdates(_server, _credentials) {
      calls.push(["applyLinuxSecurityUpdates"]);
      if (failNextLinuxSecurityApply) {
        failNextLinuxSecurityApply = false;
        throw new Error("fallo de actualizaciones de seguridad de prueba");
      }
      linuxSecurityUpdates = [];
      return { manager: linuxPackageManager, updates: [] };
    },
    async getLinuxPackageCacheState(_server, _credentials) {
      calls.push(["getLinuxPackageCacheState"]);
      return { manager: linuxPackageManager, populated: linuxPackageCachePopulated };
    },
    async cleanLinuxPackageCache(_server, _credentials) {
      calls.push(["cleanLinuxPackageCache"]);
      linuxPackageCachePopulated = false;
      return { manager: linuxPackageManager, populated: false };
    },
    async getLinuxUserState(_server, _credentials, userName) {
      calls.push(["getLinuxUserState", userName]);
      const entry = linuxUsers.get(userName);
      if (!entry) return { userName, exists: false, uid: null, gid: null, home: null, shell: null, locked: null, isSystem: false };
      return { userName, exists: true, ...entry };
    },
    async createLinuxUser(_server, _credentials, input) {
      calls.push(["createLinuxUser", input.userName, input.shell, input.createHome]);
      linuxUsers.set(input.userName, {
        uid: linuxNextUid++, gid: 1001, home: input.createHome ? `/home/${input.userName}` : null,
        shell: input.shell, locked: true, isSystem: false,
      });
      return this.getLinuxUserState(_server, _credentials, input.userName);
    },
    async deleteLinuxUser(_server, _credentials, userName, removeHome) {
      calls.push(["deleteLinuxUser", userName, removeHome]);
      linuxUsers.delete(userName);
      return this.getLinuxUserState(_server, _credentials, userName);
    },
    async setLinuxUserLocked(_server, _credentials, userName, locked) {
      calls.push(["setLinuxUserLocked", userName, locked]);
      const entry = linuxUsers.get(userName);
      if (entry) entry.locked = locked;
      return this.getLinuxUserState(_server, _credentials, userName);
    },
    async setLinuxUserShell(_server, _credentials, userName, shell) {
      calls.push(["setLinuxUserShell", userName, shell]);
      const entry = linuxUsers.get(userName);
      if (entry) entry.shell = shell;
      return this.getLinuxUserState(_server, _credentials, userName);
    },
    async getLinuxGroupState(_server, _credentials, groupName) {
      calls.push(["getLinuxGroupState", groupName]);
      const entry = linuxGroups.get(groupName);
      if (!entry) return { groupName, exists: false, gid: null, members: [], isSystem: false };
      return { groupName, exists: true, ...entry, members: [...entry.members] };
    },
    async createLinuxGroup(_server, _credentials, groupName) {
      calls.push(["createLinuxGroup", groupName]);
      linuxGroups.set(groupName, { gid: linuxNextUid++, members: [], isSystem: false });
      return this.getLinuxGroupState(_server, _credentials, groupName);
    },
    async deleteLinuxGroup(_server, _credentials, groupName) {
      calls.push(["deleteLinuxGroup", groupName]);
      linuxGroups.delete(groupName);
      return this.getLinuxGroupState(_server, _credentials, groupName);
    },
    async setLinuxGroupMember(_server, _credentials, groupName, userName, member) {
      calls.push(["setLinuxGroupMember", groupName, userName, member]);
      const entry = linuxGroups.get(groupName);
      if (entry) {
        if (member && !entry.members.includes(userName)) entry.members.push(userName);
        if (!member) entry.members = entry.members.filter((item) => item !== userName);
      }
      return this.getLinuxGroupState(_server, _credentials, groupName);
    },
    async getLinuxSshDirectiveState(_server, _credentials, directive) {
      calls.push(["getLinuxSshDirectiveState", directive]);
      const state = linuxSshState.get(directive);
      return {
        directive,
        value: state ? state.value : sshDefaultValues[directive] ?? "yes",
        dropInFile: `/etc/ssh/sshd_config.d/99-infraops-${directive}.conf`,
        dropInContent: state ? state.dropInContent : null,
      };
    },
    async getLinuxAuthorizedKeyState(_server, _credentials, userName, publicKey) {
      calls.push(["getLinuxAuthorizedKeyState", userName]);
      const entry = linuxUsers.get(userName);
      return {
        userName,
        file: `${entry?.home ?? `/home/${userName}`}/.ssh/authorized_keys`,
        present: linuxAuthorizedKeys.get(userName)?.has(publicKey) === true,
        userExists: Boolean(entry),
        isSystem: entry?.isSystem === true,
      };
    },
    async setLinuxAuthorizedKey(_server, _credentials, userName, publicKey, present) {
      calls.push(["setLinuxAuthorizedKey", userName, present]);
      const set = linuxAuthorizedKeys.get(userName) ?? new Set();
      if (present) set.add(publicKey); else set.delete(publicKey);
      linuxAuthorizedKeys.set(userName, set);
      return this.getLinuxAuthorizedKeyState(_server, _credentials, userName, publicKey);
    },
    async getLinuxSudoersTemplateState(_server, _credentials, template, groupName) {
      calls.push(["getLinuxSudoersTemplateState", template, groupName]);
      const entry = linuxGroups.get(groupName);
      return {
        template, groupName, file: `/etc/sudoers.d/infraops-${template}-${groupName}`,
        present: linuxSudoersTemplates.has(`${template}:${groupName}`),
        groupExists: Boolean(entry), isSystem: entry?.isSystem === true,
      };
    },
    async setLinuxSudoersTemplate(_server, _credentials, template, groupName, present) {
      calls.push(["setLinuxSudoersTemplate", template, groupName, present]);
      const key = `${template}:${groupName}`;
      if (present) linuxSudoersTemplates.add(key); else linuxSudoersTemplates.delete(key);
      return this.getLinuxSudoersTemplateState(_server, _credentials, template, groupName);
    },
    async getLinuxPowerState() {
      calls.push(["getLinuxPowerState"]);
      return { ...linuxPowerState };
    },
    async scheduleLinuxPower(_server, _credentials, action, delaySeconds) {
      calls.push(["scheduleLinuxPower", action, delaySeconds]);
      if (failNextLinuxPowerSchedule) {
        failNextLinuxPowerSchedule = false;
        throw new Error("fallo de energía de prueba");
      }
      linuxPowerState = { scheduled: true, action, scheduledAt: new Date(Date.now() + delaySeconds * 1000).toISOString() };
      return { ...linuxPowerState };
    },
    async cancelLinuxPower() {
      calls.push(["cancelLinuxPower"]);
      linuxPowerState = { scheduled: false, action: null, scheduledAt: null };
      return { ...linuxPowerState };
    },
    async getLinuxSecurityInventory() {
      calls.push(["getLinuxSecurityInventory"]);
      return {
        supported: true,
        selinux: {
          available: linuxSecurityState.selinux.available,
          mode: linuxSecurityState.selinux.mode,
          policy: linuxSecurityState.selinux.policy,
          booleans: [...linuxSecurityState.booleans.entries()].map(([name, enabled]) => ({ name, enabled })),
        },
        apparmor: {
          available: linuxSecurityState.apparmor.available,
          enabled: true,
          manageable: linuxSecurityState.apparmor.manageable,
          profiles: [...linuxSecurityState.apparmor.profiles.entries()].map(([name, mode]) => ({ name, mode })),
        },
      };
    },
    async getLinuxSelinuxModeState() {
      calls.push(["getLinuxSelinuxModeState"]);
      return { available: linuxSecurityState.selinux.available, mode: linuxSecurityState.selinux.mode };
    },
    async setLinuxSelinuxMode(_server, _credentials, mode) {
      calls.push(["setLinuxSelinuxMode", mode]);
      linuxSecurityState.selinux.mode = mode;
      return { available: linuxSecurityState.selinux.available, mode };
    },
    async getLinuxSelinuxBooleanState(_server, _credentials, name) {
      calls.push(["getLinuxSelinuxBooleanState", name]);
      return { available: linuxSecurityState.selinux.available, exists: linuxSecurityState.booleans.has(name), enabled: linuxSecurityState.booleans.get(name) ?? null };
    },
    async setLinuxSelinuxBoolean(_server, _credentials, name, enabled) {
      calls.push(["setLinuxSelinuxBoolean", name, enabled]);
      linuxSecurityState.booleans.set(name, enabled);
      return this.getLinuxSelinuxBooleanState(_server, _credentials, name);
    },
    async getLinuxApparmorProfileState(_server, _credentials, profile) {
      calls.push(["getLinuxApparmorProfileState", profile]);
      const mode = linuxSecurityState.apparmor.profiles.get(profile) ?? null;
      return { available: linuxSecurityState.apparmor.available, exists: mode !== null, mode, manageable: linuxSecurityState.apparmor.manageable };
    },
    async setLinuxApparmorProfileMode(_server, _credentials, profile, mode) {
      calls.push(["setLinuxApparmorProfileMode", profile, mode]);
      linuxSecurityState.apparmor.profiles.set(profile, mode);
      return this.getLinuxApparmorProfileState(_server, _credentials, profile);
    },
    async getLinuxFileAclState(_server, _credentials, _root, path) {
      calls.push(["getLinuxFileAclState", path]);
      const entries = linuxFsState.acl.get(path) ?? [];
      const raw = Buffer.from(`# file: ${path}\n`, "utf8").toString("base64");
      linuxFsState.aclSnapshots.set(raw, structuredClone(entries));
      return { available: true, exists: true, entries: structuredClone(entries), rawBase64: raw };
    },
    async setLinuxFileAcl(_server, _credentials, _root, path, entries) {
      calls.push(["setLinuxFileAcl", path, entries.length]);
      const current = linuxFsState.acl.get(path) ?? [];
      for (const entry of entries) {
        const index = current.findIndex((item) => item.type === entry.type && item.name === entry.name);
        if (index >= 0) current[index] = entry; else current.push(entry);
      }
      linuxFsState.acl.set(path, current);
      return this.getLinuxFileAclState(_server, _credentials, _root, path);
    },
    async restoreLinuxFileAcl(_server, _credentials, _root, path, rawBase64) {
      calls.push(["restoreLinuxFileAcl", path]);
      const entries = linuxFsState.aclSnapshots.get(rawBase64) ?? [];
      linuxFsState.acl.set(path, structuredClone(entries));
      return this.getLinuxFileAclState(_server, _credentials, _root, path);
    },
    async removeLinuxFileAcl(_server, _credentials, _root, path, entries) {
      calls.push(["removeLinuxFileAcl", path, entries.length]);
      const current = linuxFsState.acl.get(path) ?? [];
      linuxFsState.acl.set(path, current.filter((item) => !entries.some((entry) => entry.type === item.type && entry.name === item.name)));
      return this.getLinuxFileAclState(_server, _credentials, _root, path);
    },
    async getLinuxQuotaInventory() {
      calls.push(["getLinuxQuotaInventory"]);
      return { supported: true, filesystems: [{ mountpoint: "/", options: "rw,usrquota,grpquota" }], users: [], groups: [] };
    },
    async getLinuxQuotaState(_server, _credentials, targetType, name, filesystem) {
      calls.push(["getLinuxQuotaState", targetType, name, filesystem]);
      const entry = linuxFsState.quotas.get(`${targetType}:${name}:${filesystem}`);
      return entry ? { ...entry, targetType, name, filesystem } : { available: true, exists: false, targetType, name, filesystem, usedKb: null, softKb: null, hardKb: null };
    },
    async setLinuxQuota(_server, _credentials, targetType, name, filesystem, softKb, hardKb) {
      calls.push(["setLinuxQuota", targetType, name, filesystem, softKb, hardKb]);
      const key = `${targetType}:${name}:${filesystem}`;
      const current = linuxFsState.quotas.get(key) ?? { available: true, exists: true, usedKb: 100, softKb: 0, hardKb: 0 };
      linuxFsState.quotas.set(key, { ...current, available: true, exists: true, softKb, hardKb });
      return this.getLinuxQuotaState(_server, _credentials, targetType, name, filesystem);
    },
    async getLinuxSharesInventory() {
      calls.push(["getLinuxSharesInventory"]);
      return {
        supported: true,
        samba: { available: linuxFsState.sambaAvailable, active: true, shares: [] },
        nfs: { available: linuxFsState.nfsAvailable, exports: [] },
      };
    },
    async getLinuxNfsExportState(_server, _credentials, name) {
      calls.push(["getLinuxNfsExportState", name]);
      const entry = linuxFsState.nfs.get(name);
      return entry ? { ...entry, name } : { available: linuxFsState.nfsAvailable, name, present: false, content: null, path: null, clients: null, options: null };
    },
    async setLinuxNfsExport(_server, _credentials, name, content) {
      calls.push(["setLinuxNfsExport", name, content]);
      if (content === null) linuxFsState.nfs.delete(name);
      else {
        const match = /^(\/\S+)\s+(\S+)\(([^()]+)\)$/.exec(content);
        linuxFsState.nfs.set(name, { available: linuxFsState.nfsAvailable, name, present: true, content, path: match?.[1] ?? null, clients: match?.[2] ?? null, options: match?.[3] ?? null });
      }
      return this.getLinuxNfsExportState(_server, _credentials, name);
    },
    async getLinuxSambaShareState(_server, _credentials, name) {
      calls.push(["getLinuxSambaShareState", name]);
      const entry = linuxFsState.samba.get(name);
      return entry ? { ...entry, name } : { available: linuxFsState.sambaAvailable, name, present: false, path: null, readOnly: null };
    },
    async setLinuxSambaShare(_server, _credentials, name, _root, path, readOnly, present) {
      calls.push(["setLinuxSambaShare", name, path, readOnly, present]);
      if (present) linuxFsState.samba.set(name, { available: linuxFsState.sambaAvailable, name, present: true, path, readOnly });
      else linuxFsState.samba.delete(name);
      return this.getLinuxSambaShareState(_server, _credentials, name);
    },
    async getLinuxStorageInventory() {
      calls.push(["getLinuxStorageInventory"]);
      return { supported: true, mounts: [], fstab: [], lvm: { available: true, pvs: [], vgs: [{ name: "vg_demo", sizeBytes: 1000000000, freeBytes: 500000000, pvCount: 1 }], lvs: [] } };
    },
    async getLinuxLvmLvState(_server, _credentials, vg, lv) {
      calls.push(["getLinuxLvmLvState", vg, lv]);
      const size = linuxStorageState.lv.get(`${vg}/${lv}`);
      return { available: true, present: size !== undefined, sizeBytes: size ?? null };
    },
    async createLinuxLvmLv(_server, _credentials, vg, lv, sizeMb) {
      calls.push(["createLinuxLvmLv", vg, lv, sizeMb]);
      linuxStorageState.lv.set(`${vg}/${lv}`, sizeMb * 1024 * 1024);
      return this.getLinuxLvmLvState(_server, _credentials, vg, lv);
    },
    async removeLinuxLvmLv(_server, _credentials, vg, lv) {
      calls.push(["removeLinuxLvmLv", vg, lv]);
      linuxStorageState.lv.delete(`${vg}/${lv}`);
      return this.getLinuxLvmLvState(_server, _credentials, vg, lv);
    },
    async getLinuxLvmSnapshotState(_server, _credentials, vg, snap) {
      calls.push(["getLinuxLvmSnapshotState", vg, snap]);
      const size = linuxStorageState.snapshots.get(`${vg}/${snap}`);
      return { available: true, present: size !== undefined, sizeBytes: size ?? null };
    },
    async createLinuxLvmSnapshot(_server, _credentials, vg, _lv, snap, sizeMb) {
      calls.push(["createLinuxLvmSnapshot", vg, snap, sizeMb]);
      linuxStorageState.snapshots.set(`${vg}/${snap}`, sizeMb * 1024 * 1024);
      return this.getLinuxLvmSnapshotState(_server, _credentials, vg, snap);
    },
    async removeLinuxLvmSnapshot(_server, _credentials, vg, snap) {
      calls.push(["removeLinuxLvmSnapshot", vg, snap]);
      linuxStorageState.snapshots.delete(`${vg}/${snap}`);
      return this.getLinuxLvmSnapshotState(_server, _credentials, vg, snap);
    },
    async getLinuxFstabState(_server, _credentials, name) {
      calls.push(["getLinuxFstabState", name]);
      const entry = linuxStorageState.fstab.get(name);
      return entry ? { available: true, present: true, mounted: Boolean(entry.mounted), device: entry.device, mountpoint: entry.mountpoint, fstype: entry.fstype, options: entry.options } : { available: true, present: false, mounted: false, device: null, mountpoint: null, fstype: null, options: null };
    },
    async setLinuxFstab(_server, _credentials, name, input) {
      calls.push(["setLinuxFstab", name, input]);
      if (input === null) linuxStorageState.fstab.delete(name);
      else linuxStorageState.fstab.set(name, { ...input, mounted: true });
      return this.getLinuxFstabState(_server, _credentials, name);
    },
    async getLinuxMkfsState(_server, _credentials, device) {
      calls.push(["getLinuxMkfsState", device]);
      const entry = linuxStorageState.mkfs.get(device);
      return entry ? { available: true, exists: true, mounted: entry.mounted, fstype: entry.fstype } : { available: true, exists: false, mounted: false, fstype: null };
    },
    async runLinuxMkfs(_server, _credentials, device, fstype) {
      calls.push(["runLinuxMkfs", device, fstype]);
      linuxStorageState.mkfs.set(device, { fstype, mounted: false });
      return this.getLinuxMkfsState(_server, _credentials, device);
    },
    async getLinuxFsState(_server, _credentials, mountpoint) {
      calls.push(["getLinuxFsState", mountpoint]);
      const entry = linuxStorageState.fs.get(mountpoint);
      return entry ? { available: true, exists: true, ...entry } : { available: true, exists: false, mounted: false, fstype: null, device: null, deviceBytes: null, fsBytes: null };
    },
    async expandLinuxFilesystem(_server, _credentials, mountpoint) {
      calls.push(["expandLinuxFilesystem", mountpoint]);
      const entry = linuxStorageState.fs.get(mountpoint);
      if (entry) entry.fsBytes = entry.deviceBytes;
      return this.getLinuxFsState(_server, _credentials, mountpoint);
    },
    async getLinuxNetworkInventory() {
      calls.push(["getLinuxNetworkInventory"]);
      return { supported: true, links: [{ name: "eth0", state: "UP", mac: "52:54:00:12:34:56", kind: "ethernet" }], addresses: [{ interface: "eth0", address: "192.168.243.130", cidr: 24 }], routes: ["default via 192.168.243.1 dev eth0"], dns: { servers: ["192.168.243.1"], search: [] }, providers: { netplan: true, networkManager: false, networkd: true, ifupdown: false } };
    },
    async getLinuxNetworkDnsState() {
      calls.push(["getLinuxNetworkDnsState"]);
      return { available: linuxNetworkState.dnsAvailable, present: linuxNetworkState.dnsContent !== null, content: linuxNetworkState.dnsContent };
    },
    async setLinuxNetworkDns(_server, _credentials, content) {
      calls.push(["setLinuxNetworkDns", content]);
      linuxNetworkState.dnsContent = content;
      return this.getLinuxNetworkDnsState(_server, _credentials);
    },
    async getLinuxNetworkRouteState(_server, _credentials, destination) {
      calls.push(["getLinuxNetworkRouteState", destination]);
      const content = linuxNetworkState.routes.get(destination) ?? null;
      return { available: true, present: content !== null, content };
    },
    async setLinuxNetworkRoute(_server, _credentials, destination, gateway, device) {
      calls.push(["setLinuxNetworkRoute", destination, gateway, device]);
      linuxNetworkState.routes.set(destination, `${destination} via ${gateway}${device ? ` dev ${device}` : ""}`);
      return this.getLinuxNetworkRouteState(_server, _credentials, destination);
    },
    async removeLinuxNetworkRoute(_server, _credentials, destination) {
      calls.push(["removeLinuxNetworkRoute", destination]);
      linuxNetworkState.routes.delete(destination);
      return this.getLinuxNetworkRouteState(_server, _credentials, destination);
    },
    async restoreLinuxNetworkRoute(_server, _credentials, destination, content) {
      calls.push(["restoreLinuxNetworkRoute", destination, content]);
      linuxNetworkState.routes.set(destination, content);
      return this.getLinuxNetworkRouteState(_server, _credentials, destination);
    },
    async getLinuxTlsCertificateState(_server, _credentials, name) {
      calls.push(["getLinuxTlsCertificateState", name]);
      return { available: true, present: tlsCertificateHash !== null, sha256: tlsCertificateHash };
    },
    async deployLinuxTlsCertificate(_server, _credentials, name, certificate) {
      calls.push(["deployLinuxTlsCertificate", name]);
      tlsCertificateHash = (await import("node:crypto")).createHash("sha256").update(certificate, "utf8").digest("hex");
      return this.getLinuxTlsCertificateState(_server, _credentials, name);
    },
    async restoreLinuxTlsCertificate(_server, _credentials, name) {
      calls.push(["restoreLinuxTlsCertificate", name]);
      tlsCertificateHash = null;
      return this.getLinuxTlsCertificateState(_server, _credentials, name);
    },
    async getLinuxAppsInventory() {
      calls.push(["getLinuxAppsInventory"]);
      return { supported: true, services: [
        { service: "php-fpm", installed: false, unit: null, active: false, version: null },
        { service: "postgresql", installed: true, unit: "postgresql.service", active: appServiceActive, version: "psql 16" },
        { service: "mysql", installed: false, unit: null, active: false, version: null },
        { service: "mariadb", installed: false, unit: null, active: false, version: null },
        { service: "redis-server", installed: false, unit: null, active: false, version: null },
      ] };
    },
    async reloadLinuxAppService(_server, _credentials, service, action) {
      calls.push(["reloadLinuxAppService", service, action]);
      appServiceActive = true;
      const inv = await this.getLinuxAppsInventory();
      return inv.services.find((item) => item.service === service);
    },
    async getLinuxBackupInventory() {
      calls.push(["getLinuxBackupInventory"]);
      return { supported: true, available: true, directory: "/var/backups/infraops", backups: [...backups.entries()].map(([name, value]) => ({ name, path: `/var/backups/infraops/${name}.tar.gz`, sizeBytes: value.size, modifiedAt: "2026-12-30 00:00:00", sha256: "a".repeat(64), valid: true })) };
    },
    async getLinuxBackupState(_server, _credentials, name) {
      calls.push(["getLinuxBackupState", name]);
      const value = backups.get(name);
      return { available: true, name, present: Boolean(value), sizeBytes: value?.size ?? null, sha256: value ? "a".repeat(64) : null };
    },
    async createLinuxBackup(_server, _credentials, name, profile) {
      calls.push(["createLinuxBackup", name, profile]);
      backups.set(name, { size: 1024, profile });
      return this.getLinuxBackupState(_server, _credentials, name);
    },
    async removeLinuxBackup(_server, _credentials, name) {
      calls.push(["removeLinuxBackup", name]);
      backups.delete(name);
      return this.getLinuxBackupState(_server, _credentials, name);
    },
    async verifyLinuxBackup(_server, _credentials, name) {
      calls.push(["verifyLinuxBackup", name]);
      if (!backups.has(name)) throw new Error("El backup no existe");
      return this.getLinuxBackupState(_server, _credentials, name);
    },
    async restoreLinuxBackup(_server, _credentials, name) {
      calls.push(["restoreLinuxBackup", name]);
      if (!backups.has(name)) throw new Error("El backup no existe");
      return this.getLinuxBackupState(_server, _credentials, name);
    },
    async getLinuxLogInventory() {
      calls.push(["getLinuxLogInventory"]);
      return { supported: true, journald: { available: true, active: true, diskUsage: "Archived and active journals take up 12.0M", storage: "persistent", systemMaxUse: null, maxRetention: null }, rsyslog: { available: true, active: true, configPresent: true }, files: [] };
    },
    async getLinuxJournaldRetentionState() {
      calls.push(["getLinuxJournaldRetentionState"]);
      return { available: true, present: journaldRetention !== null, content: journaldRetention };
    },
    async setLinuxJournaldRetention(_server, _credentials, content) {
      calls.push(["setLinuxJournaldRetention", content]);
      journaldRetention = content;
      return this.getLinuxJournaldRetentionState(_server, _credentials);
    },
    async getLinuxCronJobState(_server, _credentials, name) {
      calls.push(["getLinuxCronJobState", name]);
      const job = cronJobs.get(name);
      return job ? { name, available: true, present: true, content: job } : { name, available: true, present: false, content: null };
    },
    async setLinuxCronJob(_server, _credentials, name, input) {
      calls.push(["setLinuxCronJob", name, input.schedule, input.user, input.command]);
      const content = `# INFRAOPS MANAGED CRON ${name}\n${input.schedule} ${input.user} ${input.command}\n`;
      cronJobs.set(name, content);
      return this.getLinuxCronJobState(_server, _credentials, name);
    },
    async restoreLinuxCronJob(_server, _credentials, name, content) {
      calls.push(["restoreLinuxCronJob", name]);
      if (content === null) cronJobs.delete(name); else cronJobs.set(name, content);
      return this.getLinuxCronJobState(_server, _credentials, name);
    },
    async getSystemdUnitMaskedState(_server, _credentials, unitName) {
      calls.push(["getSystemdUnitMaskedState", unitName]);
      return { unitName, state: systemdMasked ? "masked" : "enabled", masked: systemdMasked };
    },
    async setSystemdUnitMasked(_server, _credentials, unitName, masked) {
      calls.push(["setSystemdUnitMasked", unitName, masked]);
      systemdMasked = masked;
      return this.getSystemdUnitMaskedState(_server, _credentials, unitName);
    },
    async getLinuxKernelModuleState(_server, _credentials, moduleName) {
      calls.push(["getLinuxKernelModuleState", moduleName]);
      const entry = kernelModules.get(moduleName);
      return entry ? { moduleName, ...entry } : { moduleName, available: true, loaded: false };
    },
    async setLinuxKernelModuleState(_server, _credentials, moduleName, loaded) {
      calls.push(["setLinuxKernelModuleState", moduleName, loaded]);
      const entry = kernelModules.get(moduleName) ?? { available: true, loaded: false };
      kernelModules.set(moduleName, { ...entry, loaded });
      return this.getLinuxKernelModuleState(_server, _credentials, moduleName);
    },
    async getLinuxNetplanState(_server, _credentials, name) {
      calls.push(["getLinuxNetplanState", name]);
      const entry = linuxNetworkState.netplan.get(name);
      return entry ? { available: true, present: true, pending: entry.pending, content: entry.content } : { available: true, present: false, pending: false, content: null };
    },
    async applyLinuxNetplan(_server, _credentials, name, yaml, delaySeconds) {
      calls.push(["applyLinuxNetplan", name, delaySeconds]);
      linuxNetworkState.netplan.set(name, { content: yaml, pending: true });
      return this.getLinuxNetplanState(_server, _credentials, name);
    },
    async confirmLinuxNetplan(_server, _credentials, name) {
      calls.push(["confirmLinuxNetplan", name]);
      const entry = linuxNetworkState.netplan.get(name);
      if (entry) entry.pending = false;
      return this.getLinuxNetplanState(_server, _credentials, name);
    },
    async setLinuxSshDropIn(_server, _credentials, directive, content) {
      calls.push(["setLinuxSshDropIn", directive, content]);
      if (content === null) {
        linuxSshState.set(directive, { value: sshDefaultValues[directive] ?? "yes", dropInContent: null });
      } else {
        const value = content.trim().split(/\s+/).slice(1).join(" ");
        linuxSshState.set(directive, { value, dropInContent: content });
      }
      return this.getLinuxSshDirectiveState(_server, _credentials, directive);
    },
    async getLinuxWebServiceState(_server, _credentials, service) {
      calls.push(["getLinuxWebServiceState", service]);
      if (!linuxWebInstalled) {
        return { service, unit: service, installed: false, active: false, version: null, configTestOk: null, configTestMessage: null };
      }
      return {
        service, unit: service, installed: true, active: linuxWebActive,
        version: service === "nginx" ? "nginx/1.24.0" : `${service}/1.0`,
        configTestOk: linuxWebConfigTestOk,
        configTestMessage: linuxWebConfigTestOk ? null : "configtest failed: invalid directive",
      };
    },
    async applyLinuxWebServiceAction(_server, _credentials, service, action) {
      calls.push(["applyLinuxWebServiceAction", service, action]);
      if (failNextLinuxWebAction) {
        failNextLinuxWebAction = false;
        throw new Error("fallo de servicio web de prueba");
      }
      return this.getLinuxWebServiceState(_server, _credentials, service);
    },
    async getLinuxWebSiteState(_server, _credentials, webServer, siteName) {
      calls.push(["getLinuxWebSiteState", webServer, siteName]);
      const entry = linuxWebSites.get(`${webServer}:${siteName}`);
      const service = await this.getLinuxWebServiceState(_server, _credentials, webServer);
      return { webServer, siteName, available: entry?.available === true, enabled: entry?.enabled === true, service };
    },
    async setLinuxWebSiteEnabled(_server, _credentials, webServer, siteName, enabled) {
      calls.push(["setLinuxWebSiteEnabled", webServer, siteName, enabled]);
      const entry = linuxWebSites.get(`${webServer}:${siteName}`);
      if (entry) entry.enabled = enabled;
      return this.getLinuxWebSiteState(_server, _credentials, webServer, siteName);
    },
    async createLinuxWebSite(_server, _credentials, input) {
      calls.push(["createLinuxWebSite", input.webServer, input.siteName, input.port, input.serverName, input.documentRoot]);
      linuxWebSites.set(`${input.webServer}:${input.siteName}`, { available: true, enabled: true });
      return this.getLinuxWebSiteState(_server, _credentials, input.webServer, input.siteName);
    },
    async removeLinuxWebSite(_server, _credentials, webServer, siteName) {
      calls.push(["removeLinuxWebSite", webServer, siteName]);
      linuxWebSites.delete(`${webServer}:${siteName}`);
      return this.getLinuxWebSiteState(_server, _credentials, webServer, siteName);
    },
    async prepareLinuxWebService(_server, _credentials, service, port) {
      calls.push(["prepareLinuxWebService", service, port]);
      linuxWebInstalled = true;
      linuxWebActive = true;
      linuxWebConfigTestOk = true;
      return this.getLinuxWebServiceState(_server, _credentials, service);
    },
  };
}

test("motor de operaciones: catálogo, solicitud, aprobación, ejecución y rollback", async () => {
  const connector = makeConnector();
  const app = createApp({
    repository,
    registry: { winrm: connector, ssh: connector },
    sessionStore: new session.MemoryStore(),
    operationLedger: createInMemoryOperationLedger(operations),
  });
  const server = createServer(app).listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  async function request(path, { method = "GET", cookie, body, skipMetadata = false } = {}) {
    const payload = method === "POST" && path === "/api/operations" && body && !skipMetadata && body.justification === undefined && body.ticket === undefined
      ? { justification: "Motivo de prueba documentado", ticket: "INC-TEST", ...body }
      : body;
    const response = await fetch(base + path, {
      method,
      headers: {
        "content-type": "application/json",
        origin: "http://localhost:5173",
        ...(cookie ? { cookie } : {}),
      },
      body: payload === undefined ? undefined : JSON.stringify(payload),
    });
    const text = await response.text();
    const initial = { status: response.status, json: text ? JSON.parse(text) : null };
    if (response.ok && method === "POST" && /^\/api\/operations\/[^/]+\/approve$/.test(path)) {
      const operation = initial.json?.operation;
      const finalResponse = response;
      if (operation?.status === "pending" && operation.approvalCount < operation.requiredApprovals) {
        await app.locals.infrastructure.approveOperation(rootUser, operation.id);
      }
      for (let processed = 0; processed < 100; processed += 1) {
        if (!(await app.locals.infrastructure.processNextQueuedOperation("test-worker"))) break;
      }
      const id = path.split("/")[3];
      const refreshed = await fetch(`${base}/api/operations/${id}`, {
        headers: { origin: "http://localhost:5173", ...(cookie ? { cookie } : {}) },
      });
      const refreshedText = await refreshed.text();
      return { status: finalResponse.status, json: refreshedText ? JSON.parse(refreshedText) : null };
    }
    return initial;
  }
  async function approveCritical(infrastructure, id) {
    const first = await infrastructure.approveOperation(admin2, id);
    if (first.status === "pending" && first.approvalCount < first.requiredApprovals) {
      return infrastructure.approveOperation(admin3, id);
    }
    return first;
  }
  async function approveSingleAndDrain(id) {
    await app.locals.infrastructure.approveOperation(admin2, id);
    for (let processed = 0; processed < 100; processed += 1) {
      if (!(await app.locals.infrastructure.processNextQueuedOperation("test-worker"))) break;
    }
    return app.locals.infrastructure.getOperation(admin2, id);
  }
  async function approveCriticalAndDrain(id) {
    await approveCritical(app.locals.infrastructure, id);
    for (let processed = 0; processed < 100; processed += 1) {
      if (!(await app.locals.infrastructure.processNextQueuedOperation("test-worker"))) break;
    }
    return app.locals.infrastructure.getOperation(admin2, id);
  }
  async function login(email) {
    const result = await request("/api/auth/local", { method: "POST", body: { email, password } });
    assert.equal(result.status, 200);
    const setCookie = (await fetch(base + "/api/auth/local", {
      method: "POST", headers: { "content-type": "application/json", origin: "http://localhost:5173" }, body: JSON.stringify({ email, password }),
    })).headers.get("set-cookie");
    assert.ok(setCookie);
    return setCookie.split(";")[0];
  }
  try {
    const admin1Cookie = await login(admin1.email);
    const admin2Cookie = await login(admin2.email);
    const readerCookie = await login(reader.email);
    const scopedCookie = await login(scopedAdmin.email);
    const rootCookie = await login(rootUser.email);

    const catalog = await request("/api/operations/catalog", { cookie: admin1Cookie });
    assert.equal(catalog.status, 200);
    assert.equal(catalog.json.operations.length, 102);
    assert.ok(catalog.json.operations.every((entry) => entry.requiresApproval && entry.supportsDryRun && entry.allowed === true && entry.timeoutMs > 0 && entry.maxAttempts >= 1 && typeof entry.supportsRollback === "boolean" && entry.paramsSchema?.type === "object"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.scheduled_task.run" && entry.supportsRollback === false && entry.maxAttempts === 1));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.firewall.rule.delete" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.firewall.rule.update" && entry.supportsRollback === true && entry.maxAttempts === 2));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.iis.app_pool.recycle" && entry.supportsRollback === false && entry.maxAttempts === 1));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.process.terminate" && entry.supportsRollback === false && entry.maxAttempts === 1));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.scheduled_task.create" && entry.supportsRollback === true && entry.maxAttempts === 1));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.scheduled_task.update" && entry.supportsRollback === true && entry.maxAttempts === 1));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.scheduled_task.delete" && entry.supportsRollback === true && entry.maxAttempts === 1));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.update.install" && entry.supportsRollback === false && entry.maxAttempts === 1 && entry.timeoutMs === 900_000));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.power.control" && entry.risk === "change_critical" && entry.supportsRollback === true && entry.maxAttempts === 1));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.registry.set_value" && entry.risk === "change_critical" && entry.supportsRollback === true && entry.maxAttempts === 1));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.local_user.set_enabled" && entry.os === "windows"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.rdp.set_enabled" && entry.risk === "change_critical"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.iis.site.set_state" && entry.os === "windows"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.iis.app_pool.set_state" && entry.connector === "winrm"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.service.control" && entry.os === "windows"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.service.set_start_mode" && entry.connector === "winrm"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.firewall.rule.create" && entry.os === "windows"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.local_group.member.add" && entry.os === "windows"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.local_group.member.remove" && entry.os === "windows"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.sysctl.set" && entry.os === "linux"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.systemd.unit.set_enabled" && entry.connector === "ssh"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.systemd.unit.set_active" && entry.os === "linux"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.firewall.port.allow" && entry.connector === "ssh" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.firewall.port.remove" && entry.os === "linux" && entry.requiredApprovals === 1));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.package.install" && entry.os === "linux" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.package.remove" && entry.risk === "change_critical" && entry.supportsRollback === false));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.package.update_security" && entry.risk === "change_critical" && entry.timeoutMs === 900000));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.package.clean_cache" && entry.os === "linux"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.user.create" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.user.delete" && entry.risk === "change_critical"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.ssh.directive.set" && entry.risk === "change_critical"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.group.member.add" && entry.connector === "ssh"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.web.service.reload" && entry.os === "linux" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.web.site.set_enabled" && entry.connector === "ssh"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.web.site.create" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.web.site.delete" && entry.risk === "change_critical"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.web.service.prepare" && entry.risk === "change_critical"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.ssh.authorized_key.add" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.ssh.authorized_key.remove" && entry.os === "linux"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.sudoers.template.set" && entry.risk === "change_critical"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.power.schedule" && entry.risk === "change_critical" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.power.cancel" && entry.os === "linux"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.selinux.mode.set" && entry.risk === "change_critical" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.selinux.boolean.set" && entry.os === "linux"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.apparmor.profile.set_mode" && entry.risk === "change_critical"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.file.acl.set" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.file.acl.remove" && entry.risk === "change_critical"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.quota.set" && entry.risk === "change_critical"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.nfs.export.set" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.samba.share.set" && entry.os === "linux"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.lvm.lv.create" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.fs.mkfs" && entry.supportsRollback === false));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.fstab.entry.set" && entry.risk === "change_critical"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.fs.expand" && entry.os === "linux"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.lvm.snapshot.create" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.network.dns.set" && entry.risk === "change_critical"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.network.route.set" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.network.netplan.apply" && entry.supportsRollback === false));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.network.netplan.confirm" && entry.risk === "change_critical"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.systemd.unit.set_masked" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.kernel.module.set" && entry.risk === "change_critical"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.cron.job.set" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.logs.journald.retention.set" && entry.risk === "change_reversible"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.backup.create" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.backup.remove" && entry.os === "linux"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.app_service.reload" && entry.supportsRollback === true));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "linux.tls.certificate.set" && entry.risk === "change_critical"));
    assert.equal(catalog.json.integrity.algorithm, "sha256");
    assert.match(catalog.json.integrity.digest, /^[0-9a-f]{64}$/);
    assert.ok(catalog.json.operations.every((entry) => Array.isArray(entry.warnings) && entry.warnings.length > 0 && Array.isArray(entry.examples) && entry.examples.length > 0 && entry.requiredApprovals >= 1 && entry.maxOutputBytes >= 512 && typeof entry.idempotent === "boolean"));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.scheduled_task.run" && entry.idempotent === false));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.iis.app_pool.recycle" && entry.idempotent === false));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.power.control" && entry.requiredApprovals === 2));
    assert.ok(catalog.json.operations.some((entry) => entry.id === "windows.service.control" && entry.requiredApprovals === 1));
    const runbooks = await request("/api/operations/runbooks", { cookie: admin1Cookie });
    assert.equal(runbooks.status, 200);
    assert.ok(runbooks.json.runbooks.length >= 4 && runbooks.json.runbooks.every((runbook) => runbook.approved && runbook.version >= 1 && runbook.steps.length > 0));
    assert.match(runbooks.json.integrity.digest, /^[0-9a-f]{64}$/);

    const operationsBeforePreview = operations.size;
    const preview = await request("/api/operations/preview", {
      method: "POST",
      cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Mi Regla", enabled: false } },
    });
    assert.equal(preview.status, 200);
    assert.equal(preview.json.preview.dryRun, true);
    assert.equal(preview.json.preview.target, "firewall:Mi Regla");
    assert.equal(preview.json.preview.before, true);
    assert.equal(preview.json.preview.requested, false);
    assert.deepEqual(preview.json.preview.impact, { before: true, requested: false });
    assert.equal(preview.json.preview.requiredApprovals, 1);
    assert.ok(preview.json.preview.warnings.length > 0);
    assert.equal(operations.size, operationsBeforePreview);
    const criticalPreview = await request("/api/operations/preview", {
      method: "POST",
      cookie: admin1Cookie,
      body: { operationId: "windows.power.control", serverId: windowsServer.id, params: { action: "restart", delaySeconds: 60 } },
    });
    assert.equal(criticalPreview.status, 200);
    assert.equal(criticalPreview.json.preview.requiredApprovals, 2);
    const previewReader = await request("/api/operations/preview", {
      method: "POST",
      cookie: readerCookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Mi Regla", enabled: false } },
    });
    assert.equal(previewReader.status, 403);
    const previewInvalid = await request("/api/operations/preview", {
      method: "POST",
      cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Regla*", enabled: false } },
    });
    assert.equal(previewInvalid.status, 400);

    const invalid = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Regla*" , enabled: false } },
    });
    assert.equal(invalid.status, 400);
    const wrongOs = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: linuxServer.id, params: { ruleName: "Regla", enabled: false } },
    });
    assert.equal(wrongOs.status, 400);
    const missingMetadata = await request("/api/operations", {
      method: "POST", skipMetadata: true, cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Regla", enabled: false } },
    });
    assert.equal(missingMetadata.status, 400);
    const blankMetadata = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Regla", enabled: false }, justification: "   ", ticket: "INC-1" },
    });
    assert.equal(blankMetadata.status, 400);
    const invalidTicket = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Regla", enabled: false }, justification: "Motivo", ticket: "INC 2048!" },
    });
    assert.equal(invalidTicket.status, 400);
    const readerRequest = await request("/api/operations", {
      method: "POST", cookie: readerCookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Regla", enabled: false } },
    });
    assert.equal(readerRequest.status, 403);

    const now = Date.now();
    const readerWindow = await request("/api/operations/windows", {
      method: "POST", cookie: readerCookie,
      body: { name: "Ventana no autorizada", kind: "freeze", startsAt: new Date(now - 60_000).toISOString(), endsAt: new Date(now + 3_600_000).toISOString() },
    });
    assert.equal(readerWindow.status, 403);
    const invalidWindow = await request("/api/operations/windows", {
      method: "POST", cookie: admin1Cookie,
      body: { name: "Rango inválido", kind: "freeze", startsAt: new Date(now + 60_000).toISOString(), endsAt: new Date(now).toISOString() },
    });
    assert.equal(invalidWindow.status, 400);
    const freezeWindow = await request("/api/operations/windows", {
      method: "POST", cookie: admin1Cookie,
      body: { name: "Congelamiento de prueba", kind: "freeze", startsAt: new Date(now - 60_000).toISOString(), endsAt: new Date(now + 3_600_000).toISOString() },
    });
    assert.equal(freezeWindow.status, 201);
    const windowList = await request("/api/operations/windows", { cookie: admin1Cookie });
    assert.equal(windowList.status, 200);
    assert.ok(windowList.json.windows.some((window) => window.id === freezeWindow.json.window.id));
    assert.ok(audits.some((event) => event.eventType === "operation.window.created"));

    const frozenRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.service.set_start_mode", serverId: windowsServer.id, params: { serviceName: "Spooler", startupType: "manual" } },
    });
    assert.equal(frozenRequest.status, 400);
    assert.match(frozenRequest.json.error, /congelamiento activo/);
    const adminBreakGlass = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.service.set_start_mode", serverId: windowsServer.id, params: { serviceName: "Spooler", startupType: "manual" }, breakGlass: true },
    });
    assert.equal(adminBreakGlass.status, 403);
    const rootBreakGlass = await request("/api/operations", {
      method: "POST", cookie: rootCookie,
      body: { operationId: "windows.service.set_start_mode", serverId: windowsServer.id, params: { serviceName: "Spooler", startupType: "manual" }, breakGlass: true },
    });
    assert.equal(rootBreakGlass.status, 201);
    assert.equal(rootBreakGlass.json.operation.breakGlass, true);
    assert.ok(audits.some((event) => event.eventType === "operation.break_glass.used"));
    const rootApproved = await request(`/api/operations/${rootBreakGlass.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(rootApproved.status, 200);
    assert.equal(rootApproved.json.operation.status, "succeeded");
    const deleteFreeze = await request(`/api/operations/windows/${freezeWindow.json.window.id}`, { method: "DELETE", cookie: admin1Cookie });
    assert.equal(deleteFreeze.status, 200);
    assert.ok(audits.some((event) => event.eventType === "operation.window.deleted"));

    const futureMaintenance = await request("/api/operations/windows", {
      method: "POST", cookie: admin1Cookie,
      body: { name: "Mantenimiento futuro", kind: "maintenance", startsAt: new Date(now + 3_600_000).toISOString(), endsAt: new Date(now + 7_200_000).toISOString() },
    });
    assert.equal(futureMaintenance.status, 201);
    const outsideMaintenance = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.service.set_start_mode", serverId: windowsServer.id, params: { serviceName: "Spooler", startupType: "manual" } },
    });
    assert.equal(outsideMaintenance.status, 400);
    assert.match(outsideMaintenance.json.error, /ventana de mantenimiento activa/);
    await request(`/api/operations/windows/${futureMaintenance.json.window.id}`, { method: "DELETE", cookie: admin1Cookie });
    const activeMaintenance = await request("/api/operations/windows", {
      method: "POST", cookie: admin1Cookie,
      body: { name: "Mantenimiento activo", kind: "maintenance", serverId: windowsServer.id, startsAt: new Date(now - 60_000).toISOString(), endsAt: new Date(now + 3_600_000).toISOString() },
    });
    assert.equal(activeMaintenance.status, 201);
    const insideMaintenance = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.service.set_start_mode", serverId: windowsServer.id, params: { serviceName: "Spooler", startupType: "manual" } },
    });
    assert.equal(insideMaintenance.status, 201);
    await request(`/api/operations/${insideMaintenance.json.operation.id}/cancel`, { method: "POST", cookie: admin1Cookie });
    await request(`/api/operations/windows/${activeMaintenance.json.window.id}`, { method: "DELETE", cookie: admin1Cookie });

    const created = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: {
        operationId: "windows.firewall.rule.set_enabled",
        serverId: windowsServer.id,
        params: { ruleName: "Mi Regla", enabled: false },
        justification: "Abrir solo lo necesario para el mantenimiento",
        ticket: "INC-2048",
      },
    });
    assert.equal(created.status, 201);
    const operation = created.json.operation;
    assert.equal(operation.status, "pending");
    assert.equal(operation.justification, "Abrir solo lo necesario para el mantenimiento");
    assert.equal(operation.ticket, "INC-2048");
    const plan = JSON.parse(operation.planJson);
    assert.equal(plan.before, true);
    assert.equal(plan.requested, false);
    assert.ok(audits.some((event) => event.eventType === "operation.requested" && event.targetId === operation.id && event.details.ticket === "INC-2048"));
    assert.ok(connector.calls.some((call) => call[0] === "getFirewallRuleState"));
    const graphqlOperations = await request("/graphql", {
      method: "POST", cookie: admin1Cookie,
      body: { query: "query { operations { id operationId status justification ticket } }" },
    });
    assert.equal(graphqlOperations.status, 200);
    assert.ok(graphqlOperations.json.data?.operations?.some((entry) => entry.id === operation.id && entry.status === "pending" && entry.ticket === "INC-2048" && entry.justification === "Abrir solo lo necesario para el mantenimiento"), JSON.stringify(graphqlOperations.json));

    const ownApproval = await request(`/api/operations/${operation.id}/approve`, { method: "POST", cookie: admin1Cookie });
    assert.equal(ownApproval.status, 403);
    const scopedApproval = await request(`/api/operations/${operation.id}/approve`, { method: "POST", cookie: scopedCookie });
    assert.equal(scopedApproval.status, 404);

    const approved = await request(`/api/operations/${operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(approved.status, 200);
    assert.equal(approved.json.operation.status, "succeeded");
    assert.deepEqual(JSON.parse(approved.json.operation.result), {
      operationId: "windows.firewall.rule.set_enabled",
      auditRef: `operation:${operation.id}`,
      status: "succeeded",
      summary: "Desactivar regla de firewall \"Mi Regla\"",
      target: "firewall:Mi Regla",
      changes: { before: true, requested: false, observed: false },
      before: true,
      requested: false,
      observed: false,
      enabled: false,
      verified: true,
      truncated: false,
    });
    assert.ok(connector.calls.some((call) => call[0] === "setFirewallRuleEnabled" && call[2] === false));
    assert.ok(audits.some((event) => event.eventType === "operation.approved"));
    assert.ok(audits.some((event) => event.eventType === "operation.succeeded"));

    const scheduled = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.scheduled_task.set_enabled", serverId: windowsServer.id, params: { taskName: "Tarea", taskPath: "\\", enabled: false } },
    });
    assert.equal(scheduled.status, 201);
    const rejected = await request("/graphql", {
      method: "POST", cookie: admin2Cookie,
      body: { query: "mutation($id: ID!) { rejectOperation(id: $id) { status } }", variables: { id: scheduled.json.operation.id } },
    });
    assert.equal(rejected.status, 200);
    assert.equal(rejected.json.data.rejectOperation.status, "rejected");
    assert.ok(!connector.calls.some((call) => call[0] === "setScheduledTaskEnabled"));

    connector.setScheduledTaskEnabledState(false);
    const runDisabledTask = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.scheduled_task.run", serverId: windowsServer.id, params: { taskName: "Tarea", taskPath: "\\" } },
    });
    assert.equal(runDisabledTask.status, 400);
    assert.match(runDisabledTask.json.error, /no está habilitada/);
    connector.setScheduledTaskEnabledState(true);
    const runTask = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.scheduled_task.run", serverId: windowsServer.id, params: { taskName: "Tarea", taskPath: "\\" } },
    });
    assert.equal(runTask.status, 201);
    assert.equal(JSON.parse(runTask.json.operation.planJson).before, "available");
    const taskRun = await request(`/api/operations/${runTask.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(taskRun.status, 200);
    assert.equal(taskRun.json.operation.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "runScheduledTask" && call[1] === "Tarea" && call[2] === "\\"));

    const cancelRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.service.set_start_mode", serverId: windowsServer.id, params: { serviceName: "Spooler", startupType: "manual" } },
    });
    assert.equal(cancelRequest.status, 201);
    const cancelled = await request(`/api/operations/${cancelRequest.json.operation.id}/cancel`, { method: "POST", cookie: admin1Cookie });
    assert.equal(cancelled.status, 200);
    assert.equal(cancelled.json.operation.status, "cancelled");
    assert.equal(cancelled.json.operation.result, "Cancelada");
    assert.ok(audits.some((event) => event.eventType === "operation.cancelled" && event.targetId === cancelRequest.json.operation.id));
    const approveCancelled = await request(`/api/operations/${cancelRequest.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(approveCancelled.status, 404);
    const cancelAgain = await request(`/api/operations/${cancelRequest.json.operation.id}/cancel`, { method: "POST", cookie: admin1Cookie });
    assert.equal(cancelAgain.status, 400);
    const cancelByApproverRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Otra Regla", enabled: false } },
    });
    const cancellingByApprover = await request("/graphql", {
      method: "POST", cookie: admin2Cookie,
      body: { query: "mutation($id: ID!) { cancelOperation(id: $id) { status } }", variables: { id: cancelByApproverRequest.json.operation.id } },
    });
    assert.equal(cancellingByApprover.status, 200);
    assert.equal(cancellingByApprover.json.data.cancelOperation.status, "cancelled");

    const queuedCancelRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Regla En Cola", enabled: false } },
    });
    const queuedApprove = await request("/graphql", {
      method: "POST", cookie: admin2Cookie,
      body: { query: "mutation($id: ID!) { approveOperation(id: $id) { status } }", variables: { id: queuedCancelRequest.json.operation.id } },
    });
    assert.equal(queuedApprove.status, 200);
    assert.equal(queuedApprove.json.data.approveOperation.status, "queued");
    const cancelledQueued = await request(`/api/operations/${queuedCancelRequest.json.operation.id}/cancel`, { method: "POST", cookie: admin1Cookie });
    assert.equal(cancelledQueued.status, 200);
    assert.equal(cancelledQueued.json.operation.status, "cancelled");
    assert.equal(await app.locals.infrastructure.processNextQueuedOperation("test-worker"), false);

    connector.failNextFirewallSet(true);
    const failing = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Mi Regla", enabled: true } },
    });
    const failed = await request(`/api/operations/${failing.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(failed.status, 200);
    assert.equal(failed.json.operation.status, "failed");
    const failedPayload = JSON.parse(failed.json.operation.result);
    assert.equal(failedPayload.rollback, "succeeded");
    assert.equal(failedPayload.before, false);
    assert.equal(failedPayload.requested, true);
    assert.equal(connector.calls.filter((call) => call[0] === "setFirewallRuleEnabled" && call[2] === false).length, 2);
    assert.ok(audits.some((event) => event.eventType === "operation.failed"));

    const protectedService = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.service.control", serverId: windowsServer.id, params: { serviceName: "lsass", action: "stop" } },
    });
    assert.equal(protectedService.status, 400);
    const wildcardService = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.service.set_start_mode", serverId: windowsServer.id, params: { serviceName: "Spooler*", startupType: "manual" } },
    });
    assert.equal(wildcardService.status, 400);
    const invalidServiceAction = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.service.control", serverId: windowsServer.id, params: { serviceName: "Spooler", action: "disable" } },
    });
    assert.equal(invalidServiceAction.status, 400);

    const serviceStop = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.service.control", serverId: windowsServer.id, params: { serviceName: "Spooler", action: "stop" } },
    });
    assert.equal(serviceStop.status, 201);
    assert.equal(JSON.parse(serviceStop.json.operation.planJson).before, "running");
    assert.equal(JSON.parse(serviceStop.json.operation.planJson).requested, "stopped");
    const serviceStopped = await request(`/api/operations/${serviceStop.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(serviceStopped.status, 200);
    assert.equal(serviceStopped.json.operation.status, "succeeded");
    assert.equal(JSON.parse(serviceStopped.json.operation.result).observed, "stopped");

    const serviceStartMode = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.service.set_start_mode", serverId: windowsServer.id, params: { serviceName: "Spooler", startupType: "manual" } },
    });
    const startModeChanged = await request(`/api/operations/${serviceStartMode.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(startModeChanged.status, 200);
    assert.equal(startModeChanged.json.operation.status, "succeeded");
    assert.equal(JSON.parse(startModeChanged.json.operation.result).observed, "manual");

    const serviceRestart = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.service.control", serverId: windowsServer.id, params: { serviceName: "Spooler", action: "start" } },
    });
    const serviceStarted = await request(`/api/operations/${serviceRestart.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(serviceStarted.status, 200);
    assert.equal(JSON.parse(serviceStarted.json.operation.result).observed, "running");

    const failingService = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.service.control", serverId: windowsServer.id, params: { serviceName: "Spooler", action: "restart" } },
    });
    connector.failNextServiceControl(true);
    const failedService = await request(`/api/operations/${failingService.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(failedService.status, 200);
    assert.equal(failedService.json.operation.status, "failed");
    assert.equal(JSON.parse(failedService.json.operation.result).rollback, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "setWindowsServiceState" && call[1] === "Spooler" && call[2] === "start"));

    const invalidFirewallCreate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.create", serverId: windowsServer.id, params: { ruleName: "ICMP Demo", direction: "inbound", action: "allow", protocol: "icmpv4", localPort: "443", profile: "any" } },
    });
    assert.equal(invalidFirewallCreate.status, 400);
    const firewallCreate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.create", serverId: windowsServer.id, params: { ruleName: "Abrir HTTPS", direction: "inbound", action: "allow", protocol: "tcp", localPort: "443", profile: "any" } },
    });
    assert.equal(firewallCreate.status, 201);
    assert.equal(JSON.parse(firewallCreate.json.operation.planJson).before, "absent");
    assert.equal(JSON.parse(firewallCreate.json.operation.planJson).requested, "present");
    const firewallCreated = await request(`/api/operations/${firewallCreate.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(firewallCreated.status, 200);
    assert.equal(firewallCreated.json.operation.status, "succeeded");
    assert.equal(JSON.parse(firewallCreated.json.operation.result).observed, "present");
    assert.ok(connector.calls.some((call) => call[0] === "createFirewallRule" && call[1] === "Abrir HTTPS" && call[5] === "443"));
    const duplicateFirewall = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.create", serverId: windowsServer.id, params: { ruleName: "Abrir HTTPS", direction: "inbound", action: "allow", protocol: "tcp", localPort: "443", profile: "any" } },
    });
    assert.equal(duplicateFirewall.status, 400);
    assert.match(duplicateFirewall.json.error, /Ya existe/);

    const firewallDelete = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.delete", serverId: windowsServer.id, params: { ruleName: "Abrir HTTPS" } },
    });
    assert.equal(firewallDelete.status, 201);
    const deletePlan = JSON.parse(firewallDelete.json.operation.planJson);
    assert.equal(deletePlan.before, "present");
    assert.equal(deletePlan.requested, "absent");
    assert.equal(deletePlan.snapshot.protocol, "tcp");
    assert.equal(deletePlan.snapshot.localPort, "443");
    const firewallDeleted = await request(`/api/operations/${firewallDelete.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(firewallDeleted.status, 200);
    assert.equal(firewallDeleted.json.operation.status, "succeeded");
    assert.equal(JSON.parse(firewallDeleted.json.operation.result).observed, "absent");
    assert.ok(connector.calls.some((call) => call[0] === "deleteFirewallRule" && call[1] === "Abrir HTTPS"));
    const missingFirewallDelete = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.delete", serverId: windowsServer.id, params: { ruleName: "Abrir HTTPS" } },
    });
    assert.equal(missingFirewallDelete.status, 400);
    assert.match(missingFirewallDelete.json.error, /no existe/);

    const rollbackFirewallCreate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.create", serverId: windowsServer.id, params: { ruleName: "Regla Rollback", direction: "outbound", action: "block", protocol: "udp", localPort: "514", profile: "domain" } },
    });
    await request(`/api/operations/${rollbackFirewallCreate.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    const failingFirewallDelete = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.delete", serverId: windowsServer.id, params: { ruleName: "Regla Rollback" } },
    });
    connector.failNextFirewallDelete(true);
    const failedFirewallDelete = await request(`/api/operations/${failingFirewallDelete.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(failedFirewallDelete.status, 200);
    assert.equal(failedFirewallDelete.json.operation.status, "failed");
    assert.equal(JSON.parse(failedFirewallDelete.json.operation.result).rollback, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "restoreFirewallRule" && call[1] === "Regla Rollback"));

    const blockManagedPort = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.create", serverId: windowsServer.id, params: { ruleName: "Bloquear WinRM", direction: "inbound", action: "block", protocol: "tcp", localPort: "5986", profile: "any" } },
    });
    assert.equal(blockManagedPort.status, 400);
    assert.match(blockManagedPort.json.error, /puerto de acceso crítico/);
    const blockRdpPort = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.create", serverId: windowsServer.id, params: { ruleName: "Bloquear RDP", direction: "inbound", action: "block", protocol: "tcp", localPort: "3389", profile: "domain" } },
    });
    assert.equal(blockRdpPort.status, 400);
    const blockRange = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.create", serverId: windowsServer.id, params: { ruleName: "Bloquear rango", direction: "inbound", action: "block", protocol: "tcp", localPort: "5900-6000", profile: "any" } },
    });
    assert.equal(blockRange.status, 400);
    const blockAll = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.create", serverId: windowsServer.id, params: { ruleName: "Bloquear todo", direction: "inbound", action: "block", protocol: "tcp", profile: "any" } },
    });
    assert.equal(blockAll.status, 400);
    assert.match(blockAll.json.error, /puerto local concreto/);
    const allowCriticalCreate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.create", serverId: windowsServer.id, params: { ruleName: "WinRM Allow", direction: "inbound", action: "allow", protocol: "tcp", localPort: "5986", profile: "any" } },
    });
    assert.equal(allowCriticalCreate.status, 201);
    await request(`/api/operations/${allowCriticalCreate.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    const disableCriticalRule = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "WinRM Allow", enabled: false } },
    });
    assert.equal(disableCriticalRule.status, 400);
    assert.match(disableCriticalRule.json.error, /puerto de acceso crítico/);
    const deleteCriticalRule = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.delete", serverId: windowsServer.id, params: { ruleName: "WinRM Allow" } },
    });
    assert.equal(deleteCriticalRule.status, 400);
    assert.match(deleteCriticalRule.json.error, /puerto de acceso crítico/);

    const invalidUpdateEmpty = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.update", serverId: windowsServer.id, params: { ruleName: "Abrir HTTPS" } },
    });
    assert.equal(invalidUpdateEmpty.status, 400);
    const updateCandidate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.create", serverId: windowsServer.id, params: { ruleName: "Regla Update", direction: "inbound", action: "allow", protocol: "tcp", localPort: "443", profile: "any" } },
    });
    assert.equal(updateCandidate.status, 201);
    await request(`/api/operations/${updateCandidate.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    const firewallUpdate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.update", serverId: windowsServer.id, params: { ruleName: "Regla Update", action: "block" } },
    });
    assert.equal(firewallUpdate.status, 201);
    assert.equal(JSON.parse(firewallUpdate.json.operation.planJson).before, "allow|any");
    assert.equal(JSON.parse(firewallUpdate.json.operation.planJson).requested, "block|any");
    const firewallUpdated = await request(`/api/operations/${firewallUpdate.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(firewallUpdated.status, 200);
    assert.equal(firewallUpdated.json.operation.status, "succeeded");
    assert.equal(JSON.parse(firewallUpdated.json.operation.result).observed, "block|any");
    assert.ok(connector.calls.some((call) => call[0] === "updateFirewallRule" && call[1] === "Regla Update" && call[2] === "block"));
    const updateCriticalToBlock = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.update", serverId: windowsServer.id, params: { ruleName: "WinRM Allow", action: "block" } },
    });
    assert.equal(updateCriticalToBlock.status, 400);
    assert.match(updateCriticalToBlock.json.error, /puerto de acceso crítico/);
    const failingFirewallUpdate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.update", serverId: windowsServer.id, params: { ruleName: "Regla Update", profile: "domain" } },
    });
    connector.failNextFirewallUpdate(true);
    const failedFirewallUpdate = await request(`/api/operations/${failingFirewallUpdate.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(failedFirewallUpdate.status, 200);
    assert.equal(failedFirewallUpdate.json.operation.status, "failed");
    assert.equal(JSON.parse(failedFirewallUpdate.json.operation.result).rollback, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "restoreFirewallRule" && call[1] === "Regla Update"));

    const protectedProcess = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.process.terminate", serverId: windowsServer.id, params: { pid: 4, processName: "lsass.exe" } },
    });
    assert.equal(protectedProcess.status, 400);
    const invalidPid = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.process.terminate", serverId: windowsServer.id, params: { pid: 0, processName: "notepad.exe" } },
    });
    assert.equal(invalidPid.status, 400);
    connector.setWindowsProcessState({ pid: 4321, name: "notepad.exe", exists: true });
    const mismatchedProcess = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.process.terminate", serverId: windowsServer.id, params: { pid: 4321, processName: "calc.exe" } },
    });
    assert.equal(mismatchedProcess.status, 400);
    assert.match(mismatchedProcess.json.error, /PID no corresponde/);
    const missingProcess = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.process.terminate", serverId: windowsServer.id, params: { pid: 9999, processName: "notepad.exe" } },
    });
    assert.equal(missingProcess.status, 400);
    assert.match(missingProcess.json.error, /no existe/);
    const terminateProcess = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.process.terminate", serverId: windowsServer.id, params: { pid: 4321, processName: "notepad.exe" } },
    });
    assert.equal(terminateProcess.status, 201);
    assert.equal(JSON.parse(terminateProcess.json.operation.planJson).before, "present");
    assert.equal(JSON.parse(terminateProcess.json.operation.planJson).requested, "absent");
    const terminatedProcess = await request(`/api/operations/${terminateProcess.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(terminatedProcess.status, 200);
    assert.equal(terminatedProcess.json.operation.status, "succeeded");
    assert.equal(JSON.parse(terminatedProcess.json.operation.result).observed, "absent");
    assert.ok(connector.calls.some((call) => call[0] === "terminateWindowsProcess" && call[1] === 4321 && call[2] === "notepad.exe"));

    const invalidTaskProgram = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.scheduled_task.create", serverId: windowsServer.id, params: { taskName: "Tarea Nueva", taskPath: "\\", program: "C:\\Windows\\System32\\powershell.exe", triggerType: "startup" } },
    });
    assert.equal(invalidTaskProgram.status, 400);
    const invalidTaskTrigger = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.scheduled_task.create", serverId: windowsServer.id, params: { taskName: "Tarea Nueva", taskPath: "\\", program: "C:\\Windows\\System32\\notepad.exe", triggerType: "daily" } },
    });
    assert.equal(invalidTaskTrigger.status, 400);
    const createTask = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.scheduled_task.create", serverId: windowsServer.id, params: { taskName: "Tarea Nueva", taskPath: "\\", program: "C:\\Windows\\System32\\notepad.exe", arguments: "--demo", triggerType: "daily", startTime: "03:30" } },
    });
    assert.equal(createTask.status, 201);
    assert.equal(JSON.parse(createTask.json.operation.planJson).before, "absent");
    assert.equal(JSON.parse(createTask.json.operation.planJson).requested, "present");
    const createdTask = await request(`/api/operations/${createTask.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(createdTask.status, 200);
    assert.equal(createdTask.json.operation.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "registerScheduledTask" && call[1] === "Tarea Nueva" && call[4] === false));
    const duplicateTask = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.scheduled_task.create", serverId: windowsServer.id, params: { taskName: "Tarea Nueva", taskPath: "\\", program: "C:\\Windows\\System32\\notepad.exe", triggerType: "startup" } },
    });
    assert.equal(duplicateTask.status, 400);
    assert.match(duplicateTask.json.error, /ya existe/);
    const updateTask = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.scheduled_task.update", serverId: windowsServer.id, params: { taskName: "Tarea Nueva", taskPath: "\\", program: "C:\\Windows\\System32\\calc.exe", triggerType: "startup" } },
    });
    assert.equal(updateTask.status, 201);
    assert.equal(JSON.parse(updateTask.json.operation.planJson).before, "present");
    const updatedTask = await request(`/api/operations/${updateTask.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(updatedTask.status, 200);
    assert.equal(updatedTask.json.operation.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "registerScheduledTask" && call[1] === "Tarea Nueva" && call[2] === "C:\\Windows\\System32\\calc.exe" && call[4] === true));
    const rollbackUpdate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.scheduled_task.update", serverId: windowsServer.id, params: { taskName: "Tarea Nueva", taskPath: "\\", program: "C:\\Windows\\System32\\mspaint.exe", triggerType: "startup" } },
    });
    connector.failNextScheduledRegister(true);
    const failedUpdate = await request(`/api/operations/${rollbackUpdate.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(failedUpdate.status, 200);
    assert.equal(failedUpdate.json.operation.status, "failed");
    assert.equal(JSON.parse(failedUpdate.json.operation.result).rollback, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "restoreScheduledTask" && call[1] === "Tarea Nueva"));
    const deleteTask = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.scheduled_task.delete", serverId: windowsServer.id, params: { taskName: "Tarea Nueva", taskPath: "\\" } },
    });
    assert.equal(deleteTask.status, 201);
    assert.equal(JSON.parse(deleteTask.json.operation.planJson).before, "present");
    assert.equal(JSON.parse(deleteTask.json.operation.planJson).requested, "absent");
    const deletedTask = await request(`/api/operations/${deleteTask.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(deletedTask.status, 200);
    assert.equal(deletedTask.json.operation.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "unregisterScheduledTask" && call[1] === "Tarea Nueva"));
    const missingTaskDelete = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.scheduled_task.delete", serverId: windowsServer.id, params: { taskName: "Tarea Nueva", taskPath: "\\" } },
    });
    assert.equal(missingTaskDelete.status, 400);
    assert.match(missingTaskDelete.json.error, /no existe/);

    const invalidKbFormat = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.update.install", serverId: windowsServer.id, params: { kbArticleIds: ["KB123"] } },
    });
    assert.equal(invalidKbFormat.status, 400);
    const duplicateKbs = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.update.install", serverId: windowsServer.id, params: { kbArticleIds: ["KB5031234", "kb5031234"] } },
    });
    assert.equal(duplicateKbs.status, 400);
    connector.setWindowsUpdates([
      { kb: "KB5031234", title: "Actualización acumulativa", pending: true, installed: false },
      { kb: "KB5035678", title: "Actualización de seguridad", pending: true, installed: false },
    ]);
    const installUpdates = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.update.install", serverId: windowsServer.id, params: { kbArticleIds: ["KB5031234", "kb5035678"] } },
    });
    assert.equal(installUpdates.status, 201);
    const installPlan = JSON.parse(installUpdates.json.operation.planJson);
    assert.equal(installPlan.before, "pending");
    assert.equal(installPlan.requested, "installed");
    const installedUpdates = await request(`/api/operations/${installUpdates.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(installedUpdates.status, 200);
    assert.equal(installedUpdates.json.operation.status, "succeeded");
    const installedResult = JSON.parse(installedUpdates.json.operation.result);
    assert.equal(installedResult.observed, "installed");
    assert.ok(Array.isArray(installedResult.updates) && installedResult.updates.every((entry) => entry.installed === true));
    assert.ok(connector.calls.some((call) => call[0] === "installWindowsUpdates" && call[1] === "KB5031234,KB5035678"));
    const alreadyInstalled = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.update.install", serverId: windowsServer.id, params: { kbArticleIds: ["KB5031234"] } },
    });
    assert.equal(alreadyInstalled.status, 400);
    assert.match(alreadyInstalled.json.error, /deben estar pendientes/);
    connector.setWindowsUpdates([
      { kb: "KB5031111", pending: true, installed: false },
      { kb: "KB5032222", pending: false, installed: true },
    ]);
    const mixedUpdates = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.update.install", serverId: windowsServer.id, params: { kbArticleIds: ["KB5031111", "KB5032222"] } },
    });
    assert.equal(mixedUpdates.status, 400);

    const securityCategoryId = "0fa1201d-4330-4fa8-8ae9-b877473b6441";
    const definitionCategoryId = "e0789628-ce08-4437-be74-2495b842f43b";
    connector.setWindowsUpdateCompliance({
      supported: true,
      rebootRequired: false,
      truncated: false,
      lastSearchAt: "2026-12-27T10:00:00.000Z",
      history: [{ title: "Actualización anterior", date: "2026-12-20T10:00:00.000Z", operation: "1", resultCode: "2", kb: "KB5030000" }],
      pending: [
        { kb: "KB5031111", title: "Seguridad 1", categories: ["Security Updates"], categoryIds: [securityCategoryId], severity: "Critical", severityKey: "critical", requiresReboot: true, isDownloaded: false, eulaAccepted: true, sizeBytes: 1000 },
        { kb: "KB5032222", title: "Seguridad 2", categories: ["Security Updates"], categoryIds: [securityCategoryId], severity: "Important", severityKey: "important", requiresReboot: true, isDownloaded: true, eulaAccepted: true, sizeBytes: 2000 },
        { kb: "KB5033333", title: "Definiciones", categories: ["Definition Updates"], categoryIds: [definitionCategoryId], severity: null, severityKey: "unspecified", requiresReboot: false, isDownloaded: false, eulaAccepted: true, sizeBytes: 500 },
      ],
    });
    const invalidUpdateCategory = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.update.install_by_category", serverId: windowsServer.id, params: { category: "drivers" } },
    });
    assert.equal(invalidUpdateCategory.status, 400);
    const invalidUpdateMax = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.update.install_by_category", serverId: windowsServer.id, params: { category: "security", maxUpdates: 21 } },
    });
    assert.equal(invalidUpdateMax.status, 400);
    const tooManyCategoryUpdates = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.update.install_by_category", serverId: windowsServer.id, params: { category: "security", maxUpdates: 1 } },
    });
    assert.equal(tooManyCategoryUpdates.status, 400);
    assert.match(tooManyCategoryUpdates.json.error, /Hay 2 actualizaciones pendientes/);
    const installSecurityUpdates = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.update.install_by_category", serverId: windowsServer.id, params: { category: "security" } },
    });
    assert.equal(installSecurityUpdates.status, 201);
    assert.equal(JSON.parse(installSecurityUpdates.json.operation.planJson).before, "pending");
    assert.equal(JSON.parse(installSecurityUpdates.json.operation.planJson).requested, "installed");
    await approveCritical(app.locals.infrastructure, installSecurityUpdates.json.operation.id);
    while (await app.locals.infrastructure.processNextQueuedOperation("test-worker")) { /* drena cola */ }
    const securityUpdatesApproved = await app.locals.infrastructure.getOperation(admin2, installSecurityUpdates.json.operation.id);
    assert.equal(securityUpdatesApproved.status, "succeeded");
    const securityResult = JSON.parse(securityUpdatesApproved.result);
    assert.equal(securityResult.observed, "installed");
    assert.equal(securityResult.category, "security");
    assert.ok(connector.calls.some((call) => call[0] === "installWindowsUpdatesByCategory" && call[1] === "security" && call[2] === 10));
    const noSecurityUpdates = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.update.install_by_category", serverId: windowsServer.id, params: { category: "security" } },
    });
    assert.equal(noSecurityUpdates.status, 400);
    assert.match(noSecurityUpdates.json.error, /No hay actualizaciones pendientes/);
    const installDefinitionUpdates = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.update.install_by_category", serverId: windowsServer.id, params: { category: "definition", maxUpdates: 5 } },
    });
    assert.equal(installDefinitionUpdates.status, 201);
    await approveCritical(app.locals.infrastructure, installDefinitionUpdates.json.operation.id);
    while (await app.locals.infrastructure.processNextQueuedOperation("test-worker")) { /* drena cola */ }
    const definitionUpdatesApproved = await app.locals.infrastructure.getOperation(admin2, installDefinitionUpdates.json.operation.id);
    assert.equal(definitionUpdatesApproved.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "installWindowsUpdatesByCategory" && call[1] === "definition" && call[2] === 5));

    const invalidDriveLetter = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.volume.extend", serverId: windowsServer.id, params: { driveLetter: "CC", sizeGB: 20 } },
    });
    assert.equal(invalidDriveLetter.status, 400);
    const invalidVolumeSize = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.volume.extend", serverId: windowsServer.id, params: { driveLetter: "D", sizeGB: 2.5 } },
    });
    assert.equal(invalidVolumeSize.status, 400);
    const smallerVolume = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.volume.extend", serverId: windowsServer.id, params: { driveLetter: "d:", sizeGB: 5 } },
    });
    assert.equal(smallerVolume.status, 400);
    assert.match(smallerVolume.json.error, /mayor que el tamaño actual/);
    const tooLargeVolume = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.volume.extend", serverId: windowsServer.id, params: { driveLetter: "D", sizeGB: 60 } },
    });
    assert.equal(tooLargeVolume.status, 400);
    assert.match(tooLargeVolume.json.error, /supera el tamaño máximo/);
    const extendVolume = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.volume.extend", serverId: windowsServer.id, params: { driveLetter: "d:", sizeGB: 20 } },
    });
    assert.equal(extendVolume.status, 201);
    assert.equal(JSON.parse(extendVolume.json.operation.planJson).before, String(10 * 1024 ** 3));
    assert.equal(JSON.parse(extendVolume.json.operation.planJson).requested, String(20 * 1024 ** 3));
    await approveCritical(app.locals.infrastructure, extendVolume.json.operation.id);
    while (await app.locals.infrastructure.processNextQueuedOperation("test-worker")) { /* drena cola */ }
    const extendedVolume = await app.locals.infrastructure.getOperation(admin2, extendVolume.json.operation.id);
    assert.equal(extendedVolume.status, "succeeded");
    assert.equal(JSON.parse(extendedVolume.result).observed, String(20 * 1024 ** 3));
    assert.equal(JSON.parse(extendedVolume.result).fileSystem, "NTFS");
    assert.ok(connector.calls.some((call) => call[0] === "extendWindowsVolume" && call[1] === "D" && call[2] === 20 * 1024 ** 3));
    connector.failNextVolumeExtend(true);
    const failedVolumeExtend = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.volume.extend", serverId: windowsServer.id, params: { driveLetter: "D", sizeGB: 30 } },
    });
    assert.equal(failedVolumeExtend.status, 201);
    await approveCritical(app.locals.infrastructure, failedVolumeExtend.json.operation.id);
    while (await app.locals.infrastructure.processNextQueuedOperation("test-worker")) { /* drena cola */ }
    const failedVolumeExtendApproved = await app.locals.infrastructure.getOperation(admin2, failedVolumeExtend.json.operation.id);
    assert.equal(failedVolumeExtendApproved.status, "failed");
    assert.equal(JSON.parse(failedVolumeExtendApproved.result).rollback, "not_supported");
    connector.setVolumeState({ driveLetter: "Z", exists: false, sizeBytes: null, maxSupportedBytes: null, fileSystem: null, partitionNumber: null });
    const missingVolume = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.volume.extend", serverId: windowsServer.id, params: { driveLetter: "Z", sizeGB: 5 } },
    });
    assert.equal(missingVolume.status, 400);
    assert.match(missingVolume.json.error, /no existe/);

    const serverCertificateThumbprint = "A".repeat(40);
    const otherCertificateThumbprint = "B".repeat(40);
    const testPfxBase64 = Buffer.from("infraops-pfx-fixture-payload-".repeat(10)).toString("base64");
    const invalidCertificateThumbprint = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.certificate.import", serverId: windowsServer.id, params: { thumbprint: "xyz", pfxBase64: testPfxBase64, password: "PfxPassword-123" } },
    });
    assert.equal(invalidCertificateThumbprint.status, 400);
    const invalidCertificatePfx = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.certificate.import", serverId: windowsServer.id, params: { thumbprint: serverCertificateThumbprint, pfxBase64: "!!!", password: "PfxPassword-123" } },
    });
    assert.equal(invalidCertificatePfx.status, 400);
    const importCertificate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.certificate.import", serverId: windowsServer.id, params: { thumbprint: serverCertificateThumbprint.toLowerCase(), pfxBase64: testPfxBase64, password: "PfxPassword-123" } },
    });
    assert.equal(importCertificate.status, 201);
    assert.equal(JSON.parse(importCertificate.json.operation.planJson).before, "absent");
    assert.equal(JSON.parse(importCertificate.json.operation.planJson).requested, "present");
    const importCertificateParams = JSON.parse(importCertificate.json.operation.paramsJson);
    assert.equal(importCertificateParams.thumbprint, serverCertificateThumbprint);
    assert.equal(importCertificateParams.pfxBase64, "[redacted]");
    assert.equal(importCertificateParams.password, "[redacted]");
    const storedImportCertificate = operations.get(importCertificate.json.operation.id);
    assert.match(storedImportCertificate.paramsJson, /enc:v1:/);
    assert.doesNotMatch(storedImportCertificate.paramsJson, /PfxPassword-123/);
    assert.ok(!storedImportCertificate.paramsJson.includes(testPfxBase64));
    await approveCritical(app.locals.infrastructure, importCertificate.json.operation.id);
    while (await app.locals.infrastructure.processNextQueuedOperation("test-worker")) { /* drena cola */ }
    const importedCertificate = await app.locals.infrastructure.getOperation(admin2, importCertificate.json.operation.id);
    assert.equal(importedCertificate.status, "succeeded");
    assert.equal(JSON.parse(importedCertificate.result).observed, "present");
    assert.ok(connector.calls.some((call) => call[0] === "importWindowsCertificate" && call[1] === serverCertificateThumbprint));
    connector.failNextCertificateImportAfterImport(true);
    const failedImportCertificate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.certificate.import", serverId: windowsServer.id, params: { thumbprint: otherCertificateThumbprint, pfxBase64: testPfxBase64, password: "PfxPassword-123" } },
    });
    assert.equal(failedImportCertificate.status, 201);
    await approveCritical(app.locals.infrastructure, failedImportCertificate.json.operation.id);
    while (await app.locals.infrastructure.processNextQueuedOperation("test-worker")) { /* drena cola */ }
    const failedImportedCertificate = await app.locals.infrastructure.getOperation(admin2, failedImportCertificate.json.operation.id);
    assert.equal(failedImportedCertificate.status, "failed");
    assert.equal(JSON.parse(failedImportedCertificate.result).rollback, "succeeded");
    assert.equal(connector.calls.at(-1)[0], "removeWindowsCertificate");
    assert.equal(connector.calls.at(-1)[1], otherCertificateThumbprint);
    const deleteCertificate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.certificate.delete", serverId: windowsServer.id, params: { thumbprint: serverCertificateThumbprint } },
    });
    assert.equal(deleteCertificate.status, 201);
    assert.equal(JSON.parse(deleteCertificate.json.operation.planJson).before, "present");
    assert.equal(JSON.parse(deleteCertificate.json.operation.planJson).requested, "absent");
    await approveCritical(app.locals.infrastructure, deleteCertificate.json.operation.id);
    while (await app.locals.infrastructure.processNextQueuedOperation("test-worker")) { /* drena cola */ }
    const deletedCertificate = await app.locals.infrastructure.getOperation(admin2, deleteCertificate.json.operation.id);
    assert.equal(deletedCertificate.status, "succeeded");
    assert.equal(JSON.parse(deletedCertificate.result).observed, "absent");
    assert.ok(connector.calls.some((call) => call[0] === "removeWindowsCertificate" && call[1] === serverCertificateThumbprint));
    const missingCertificateDelete = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.certificate.delete", serverId: windowsServer.id, params: { thumbprint: serverCertificateThumbprint } },
    });
    assert.equal(missingCertificateDelete.status, 400);
    assert.match(missingCertificateDelete.json.error, /no existe/);
    assert.doesNotMatch(JSON.stringify(audits), /PfxPassword-123/);

    const retryNonFailed = await request(`/api/operations/${firewallDelete.json.operation.id}/retry`, { method: "POST", cookie: admin1Cookie });
    assert.equal(retryNonFailed.status, 400);
    assert.match(retryNonFailed.json.error, /operaciones fallidas/);
    const retried = await request(`/api/operations/${failedFirewallDelete.json.operation.id}/retry`, { method: "POST", cookie: admin1Cookie });
    assert.equal(retried.status, 201);
    assert.equal(retried.json.operation.status, "pending");
    assert.notEqual(retried.json.operation.id, failedFirewallDelete.json.operation.id);
    assert.equal(retried.json.operation.paramsJson, failedFirewallDelete.json.operation.paramsJson);
    assert.equal(retried.json.operation.justification, failedFirewallDelete.json.operation.justification);
    assert.equal(retried.json.operation.ticket, failedFirewallDelete.json.operation.ticket);
    assert.ok(audits.some((event) => event.eventType === "operation.retry.requested" && event.targetId === retried.json.operation.id && event.details.retryOf === failedFirewallDelete.json.operation.id));
    const cancelRetry = await request(`/api/operations/${retried.json.operation.id}/cancel`, { method: "POST", cookie: admin1Cookie });
    assert.equal(cancelRetry.status, 200);

    const invalidGroupMember = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_group.member.add", serverId: windowsServer.id, params: { group: "remote_desktop_users", member: "operador*" } },
    });
    assert.equal(invalidGroupMember.status, 400);
    const invalidGroup = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_group.member.add", serverId: windowsServer.id, params: { group: "administrators", member: "operador" } },
    });
    assert.equal(invalidGroup.status, 400);
    const groupAdd = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_group.member.add", serverId: windowsServer.id, params: { group: "remote_desktop_users", member: "operador" } },
    });
    const groupAdded = await request(`/api/operations/${groupAdd.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(groupAdded.status, 200);
    assert.equal(groupAdded.json.operation.status, "succeeded");
    assert.equal(JSON.parse(groupAdded.json.operation.result).observed, true);
    assert.ok(connector.calls.some((call) => call[0] === "setLocalGroupMember" && call[1] === "S-1-5-32-555" && call[2] === "operador" && call[3] === true));
    const groupRemove = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_group.member.remove", serverId: windowsServer.id, params: { group: "remote_desktop_users", member: "operador" } },
    });
    const groupRemoved = await request(`/api/operations/${groupRemove.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(groupRemoved.status, 200);
    assert.equal(groupRemoved.json.operation.status, "succeeded");
    assert.equal(JSON.parse(groupRemoved.json.operation.result).observed, false);

    const protectedLocalUser = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.set_enabled", serverId: windowsServer.id, params: { userName: "Administrator", enabled: false } },
    });
    assert.equal(protectedLocalUser.status, 400);
    const invalidLocalUser = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.set_enabled", serverId: windowsServer.id, params: { userName: "operador*", enabled: false } },
    });
    assert.equal(invalidLocalUser.status, 400);
    const localUserDisable = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.set_enabled", serverId: windowsServer.id, params: { userName: "operador", enabled: false } },
    });
    assert.equal(localUserDisable.status, 201);
    assert.equal(JSON.parse(localUserDisable.json.operation.planJson).before, true);
    const localUserDisabled = await request(`/api/operations/${localUserDisable.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(localUserDisabled.status, 200);
    assert.equal(localUserDisabled.json.operation.status, "succeeded");
    assert.equal(JSON.parse(localUserDisabled.json.operation.result).observed, false);
    assert.ok(connector.calls.some((call) => call[0] === "setLocalUserEnabled" && call[1] === "operador" && call[2] === false));

    const invalidRdp = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.rdp.set_enabled", serverId: windowsServer.id, params: { enabled: "no" } },
    });
    assert.equal(invalidRdp.status, 400);
    const rdpDisable = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.rdp.set_enabled", serverId: windowsServer.id, params: { enabled: false } },
    });
    assert.equal(rdpDisable.status, 201);
    assert.equal(JSON.parse(rdpDisable.json.operation.planJson).before, true);
    const rdpDisabled = await request(`/api/operations/${rdpDisable.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(rdpDisabled.status, 200);
    assert.equal(rdpDisabled.json.operation.status, "succeeded");
    assert.equal(JSON.parse(rdpDisabled.json.operation.result).observed, false);
    assert.ok(connector.calls.some((call) => call[0] === "setRdpEnabled" && call[1] === false));

    const invalidIisName = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.site.set_state", serverId: windowsServer.id, params: { siteName: "Default Web Site*", state: "stopped" } },
    });
    assert.equal(invalidIisName.status, 400);
    const invalidIisState = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.app_pool.set_state", serverId: windowsServer.id, params: { appPoolName: "DefaultAppPool", state: "recycled" } },
    });
    assert.equal(invalidIisState.status, 400);
    const iisSiteStop = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.site.set_state", serverId: windowsServer.id, params: { siteName: "Default Web Site", state: "stopped" } },
    });
    assert.equal(iisSiteStop.status, 201);
    assert.equal(JSON.parse(iisSiteStop.json.operation.planJson).before, "started");
    const iisSiteStopped = await request(`/api/operations/${iisSiteStop.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(iisSiteStopped.status, 200);
    assert.equal(iisSiteStopped.json.operation.status, "succeeded");
    assert.equal(JSON.parse(iisSiteStopped.json.operation.result).observed, "stopped");
    assert.ok(connector.calls.some((call) => call[0] === "setIisSiteState" && call[1] === "Default Web Site" && call[2] === "stopped"));
    const iisPoolStop = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.app_pool.set_state", serverId: windowsServer.id, params: { appPoolName: "DefaultAppPool", state: "stopped" } },
    });
    const iisPoolStopped = await request(`/api/operations/${iisPoolStop.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(iisPoolStopped.status, 200);
    assert.equal(iisPoolStopped.json.operation.status, "succeeded");
    assert.equal(JSON.parse(iisPoolStopped.json.operation.result).observed, "stopped");
    assert.ok(connector.calls.some((call) => call[0] === "setIisAppPoolState" && call[1] === "DefaultAppPool" && call[2] === "stopped"));
    const recycleStoppedPool = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.app_pool.recycle", serverId: windowsServer.id, params: { appPoolName: "DefaultAppPool" } },
    });
    assert.equal(recycleStoppedPool.status, 400);
    assert.match(recycleStoppedPool.json.error, /debe estar iniciado/);
    await connector.setIisAppPoolState(windowsServer, {}, "DefaultAppPool", "started");
    const recyclePool = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.app_pool.recycle", serverId: windowsServer.id, params: { appPoolName: "DefaultAppPool" } },
    });
    assert.equal(recyclePool.status, 201);
    assert.equal(JSON.parse(recyclePool.json.operation.planJson).before, "started");
    const recycledPool = await request(`/api/operations/${recyclePool.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(recycledPool.status, 200);
    assert.equal(recycledPool.json.operation.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "recycleIisAppPool" && call[1] === "DefaultAppPool"));

    const invalidPowerDelay = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.power.control", serverId: windowsServer.id, params: { action: "restart", delaySeconds: 5 } },
    });
    assert.equal(invalidPowerDelay.status, 400);
    connector.failNextPowerSchedule(true);
    const failedPower = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.power.control", serverId: windowsServer.id, params: { action: "restart", delaySeconds: 30 } },
    });
    assert.equal(failedPower.status, 201);
    const failedPowerApproved = await request(`/api/operations/${failedPower.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(failedPowerApproved.status, 200);
    assert.equal(failedPowerApproved.json.operation.status, "failed");
    assert.equal(JSON.parse(failedPowerApproved.json.operation.result).rollback, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "cancelScheduledPowerAction"));
    const powerRestartRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.power.control", serverId: windowsServer.id, params: { action: "restart" } },
    });
    assert.equal(powerRestartRequest.status, 201);
    const powerRestartPlan = JSON.parse(powerRestartRequest.json.operation.planJson);
    assert.equal(powerRestartPlan.before, "idle");
    assert.equal(powerRestartPlan.requested, "restart");
    const powerRestartApproved = await request(`/api/operations/${powerRestartRequest.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(powerRestartApproved.status, 200);
    assert.equal(powerRestartApproved.json.operation.status, "succeeded");
    const powerRestartResult = JSON.parse(powerRestartApproved.json.operation.result);
    assert.equal(powerRestartResult.observed, "restart");
    assert.equal(powerRestartResult.scheduledAt, "2026-12-27T01:00:00.000Z");
    assert.ok(connector.calls.some((call) => call[0] === "schedulePowerAction" && call[1] === "restart" && call[2] === 60));
    const powerConflict = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.power.control", serverId: windowsServer.id, params: { action: "shutdown" } },
    });
    assert.equal(powerConflict.status, 400);
    assert.match(powerConflict.json.error, /Ya existe una acción de energía programada/);
    connector.resetPowerSchedule();
    const shutdownPower = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.power.control", serverId: windowsServer.id, params: { action: "shutdown", delaySeconds: 120 } },
    });
    assert.equal(shutdownPower.status, 201);
    const shutdownApproved = await request(`/api/operations/${shutdownPower.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(shutdownApproved.status, 200);
    assert.equal(shutdownApproved.json.operation.status, "succeeded");
    assert.equal(JSON.parse(shutdownApproved.json.operation.result).observed, "shutdown");
    assert.ok(connector.calls.some((call) => call[0] === "schedulePowerAction" && call[1] === "shutdown" && call[2] === 120));
    connector.resetPowerSchedule();
    const reservedPowerTask = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: {
        operationId: "windows.scheduled_task.create",
        serverId: windowsServer.id,
        params: { taskName: "PowerAction", taskPath: "\\InfraOps\\", program: "C:\\Windows\\System32\\notepad.exe", triggerType: "startup" },
      },
    });
    assert.equal(reservedPowerTask.status, 400);
    assert.match(reservedPowerTask.json.error, /reservada para operaciones de energía/);

    const invalidRegistrySetting = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.registry.set_value", serverId: windowsServer.id, params: { setting: "HKLM\\SAM\\SAM", enabled: true } },
    });
    assert.equal(invalidRegistrySetting.status, 400);
    const registrySet = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.registry.set_value", serverId: windowsServer.id, params: { setting: "clear_pagefile_at_shutdown", enabled: true } },
    });
    assert.equal(registrySet.status, 201);
    const registryPlan = JSON.parse(registrySet.json.operation.planJson);
    assert.equal(registryPlan.before, "absent");
    assert.equal(registryPlan.requested, "1");
    await approveCritical(app.locals.infrastructure, registrySet.json.operation.id);
    while (await app.locals.infrastructure.processNextQueuedOperation("test-worker")) { /* drena cola */ }
    const registryApproved = await app.locals.infrastructure.getOperation(admin2, registrySet.json.operation.id);
    assert.equal(registryApproved.status, "succeeded");
    assert.equal(JSON.parse(registryApproved.result).observed, "1");
    assert.ok(connector.calls.some((call) => call[0] === "setWindowsRegistryValue" && call[1] === "clear_pagefile_at_shutdown" && call[2] === true && call[3] === 1));
    connector.failNextRegistrySet(true);
    const registryRollback = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.registry.set_value", serverId: windowsServer.id, params: { setting: "limit_blank_password_use", enabled: false } },
    });
    assert.equal(registryRollback.status, 201);
    const registryRollbackPlan = JSON.parse(registryRollback.json.operation.planJson);
    assert.equal(registryRollbackPlan.before, "1");
    assert.equal(registryRollbackPlan.requested, "0");
    await approveCritical(app.locals.infrastructure, registryRollback.json.operation.id);
    while (await app.locals.infrastructure.processNextQueuedOperation("test-worker")) { /* drena cola */ }
    const registryRollbackApproved = await app.locals.infrastructure.getOperation(admin2, registryRollback.json.operation.id);
    assert.equal(registryRollbackApproved.status, "failed");
    assert.equal(JSON.parse(registryRollbackApproved.result).rollback, "succeeded");
    assert.equal(connector.calls.at(-1)[0], "setWindowsRegistryValue");
    assert.equal(connector.calls.at(-1)[1], "limit_blank_password_use");
    assert.equal(connector.calls.at(-1)[2], true);
    assert.equal(connector.calls.at(-1)[3], 1);

    const drainOperations = async () => {
      while (await app.locals.infrastructure.processNextQueuedOperation("test-worker")) { /* drena cola */ }
    };

    const invalidFirewallProfile = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.profile.set_enabled", serverId: windowsServer.id, params: { profile: "all", enabled: false } },
    });
    assert.equal(invalidFirewallProfile.status, 400);

    const invalidFirewallInbound = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.profile.set_defaults", serverId: windowsServer.id, params: { profile: "private", defaultInboundAction: "allow" } },
    });
    assert.equal(invalidFirewallInbound.status, 400);
    assert.match(invalidFirewallInbound.json.error, /tráfico entrante/);

    const invalidFirewallLogging = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.profile.set_logging", serverId: windowsServer.id, params: { profile: "public", logMaxSizeKilobytes: 40000 } },
    });
    assert.equal(invalidFirewallLogging.status, 400);

    await connector.setWindowsFirewallProfileEnabled(windowsServer, {}, "domain", false);
    await connector.setWindowsFirewallProfileEnabled(windowsServer, {}, "private", false);
    const lastFirewallProfile = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.profile.set_enabled", serverId: windowsServer.id, params: { profile: "public", enabled: false } },
    });
    assert.equal(lastFirewallProfile.status, 400);
    assert.match(lastFirewallProfile.json.error, /último perfil/);
    await connector.setWindowsFirewallProfileEnabled(windowsServer, {}, "domain", true);
    await connector.setWindowsFirewallProfileEnabled(windowsServer, {}, "private", true);

    const firewallProfileDisable = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.profile.set_enabled", serverId: windowsServer.id, params: { profile: "public", enabled: false } },
    });
    assert.equal(firewallProfileDisable.status, 201);
    assert.equal(JSON.parse(firewallProfileDisable.json.operation.planJson).before, true);
    assert.equal(JSON.parse(firewallProfileDisable.json.operation.planJson).requested, false);
    await approveCritical(app.locals.infrastructure, firewallProfileDisable.json.operation.id);
    await drainOperations();
    const firewallProfileDisabled = await app.locals.infrastructure.getOperation(admin2, firewallProfileDisable.json.operation.id);
    assert.equal(firewallProfileDisabled.status, "succeeded");
    assert.equal(JSON.parse(firewallProfileDisabled.result).observed, false);
    assert.ok(connector.calls.some((call) => call[0] === "setWindowsFirewallProfileEnabled" && call[1] === "public" && call[2] === false));

    connector.failNextFirewallProfileSet(true);
    const firewallProfileRollback = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.profile.set_enabled", serverId: windowsServer.id, params: { profile: "public", enabled: true } },
    });
    assert.equal(firewallProfileRollback.status, 201);
    await approveCritical(app.locals.infrastructure, firewallProfileRollback.json.operation.id);
    await drainOperations();
    const firewallProfileRolledBack = await app.locals.infrastructure.getOperation(admin2, firewallProfileRollback.json.operation.id);
    assert.equal(firewallProfileRolledBack.status, "failed");
    assert.equal(JSON.parse(firewallProfileRolledBack.result).rollback, "succeeded");
    assert.equal(connector.calls.at(-1)[0], "setWindowsFirewallProfileEnabled");
    assert.equal(connector.calls.at(-1)[1], "public");
    assert.equal(connector.calls.at(-1)[2], false);

    const firewallDefaults = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.profile.set_defaults", serverId: windowsServer.id, params: { profile: "private", defaultOutboundAction: "block" } },
    });
    assert.equal(firewallDefaults.status, 201);
    assert.equal(JSON.parse(firewallDefaults.json.operation.planJson).before, "block|allow");
    assert.equal(JSON.parse(firewallDefaults.json.operation.planJson).requested, "block|block");
    await approveCritical(app.locals.infrastructure, firewallDefaults.json.operation.id);
    await drainOperations();
    const firewallDefaultsApproved = await app.locals.infrastructure.getOperation(admin2, firewallDefaults.json.operation.id);
    assert.equal(firewallDefaultsApproved.status, "succeeded");
    assert.equal(JSON.parse(firewallDefaultsApproved.result).observed, "block|block");
    assert.ok(connector.calls.some((call) => call[0] === "setWindowsFirewallProfileDefaults" && call[1] === "private" && call[2] === "block" && call[3] === "block"));

    const firewallLogging = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.profile.set_logging", serverId: windowsServer.id, params: { profile: "domain", logBlocked: true, logMaxSizeKilobytes: 8192 } },
    });
    assert.equal(firewallLogging.status, 201);
    assert.equal(JSON.parse(firewallLogging.json.operation.planJson).before, "true|false|4096");
    assert.equal(JSON.parse(firewallLogging.json.operation.planJson).requested, "true|false|8192");
    await approveCritical(app.locals.infrastructure, firewallLogging.json.operation.id);
    await drainOperations();
    const firewallLoggingApproved = await app.locals.infrastructure.getOperation(admin2, firewallLogging.json.operation.id);
    assert.equal(firewallLoggingApproved.status, "succeeded");
    assert.equal(JSON.parse(firewallLoggingApproved.result).observed, "true|false|8192");
    assert.ok(connector.calls.some((call) => call[0] === "setWindowsFirewallProfileLogging" && call[1] === "domain" && call[2] === true && call[3] === false && call[4] === 8192));

    const invalidNetworkIndex = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.network_profile.set_category", serverId: windowsServer.id, params: { interfaceIndex: 0, category: "private" } },
    });
    assert.equal(invalidNetworkIndex.status, 400);
    const invalidNetworkCategory = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.network_profile.set_category", serverId: windowsServer.id, params: { interfaceIndex: 1, category: "domain" } },
    });
    assert.equal(invalidNetworkCategory.status, 400);
    connector.setNetworkProfileCategory("domain");
    const domainNetworkProfile = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.network_profile.set_category", serverId: windowsServer.id, params: { interfaceIndex: 1, category: "private" } },
    });
    assert.equal(domainNetworkProfile.status, 400);
    assert.match(domainNetworkProfile.json.error, /dominio/);
    connector.setNetworkProfileCategory("public");
    const networkProfileChange = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.network_profile.set_category", serverId: windowsServer.id, params: { interfaceIndex: 1, category: "private" } },
    });
    assert.equal(networkProfileChange.status, 201);
    assert.equal(JSON.parse(networkProfileChange.json.operation.planJson).before, "public");
    assert.equal(JSON.parse(networkProfileChange.json.operation.planJson).requested, "private");
    await approveCritical(app.locals.infrastructure, networkProfileChange.json.operation.id);
    await drainOperations();
    const networkProfileApproved = await app.locals.infrastructure.getOperation(admin2, networkProfileChange.json.operation.id);
    assert.equal(networkProfileApproved.status, "succeeded", networkProfileApproved.result ?? "");
    assert.equal(JSON.parse(networkProfileApproved.result).observed, "private");
    assert.ok(connector.calls.some((call) => call[0] === "setWindowsNetworkProfileCategory" && call[1] === 1 && call[2] === "private"));

    const weakLocalUserPassword = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.create", serverId: windowsServer.id, params: { userName: "nuevo.usuario", password: "corta" } },
    });
    assert.equal(weakLocalUserPassword.status, 400);
    const protectedLocalUserCreate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.create", serverId: windowsServer.id, params: { userName: "Administrator", password: "ClaveSegura-1234!" } },
    });
    assert.equal(protectedLocalUserCreate.status, 400);
    const longLocalUserDescription = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.create", serverId: windowsServer.id, params: { userName: "nuevo.usuario", password: "ClaveSegura-1234!", description: "x".repeat(49) } },
    });
    assert.equal(longLocalUserDescription.status, 400);
    const controlLocalUserDescription = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.set_description", serverId: windowsServer.id, params: { userName: "operador", description: "linea\nnueva" } },
    });
    assert.equal(controlLocalUserDescription.status, 400);
    const protectedLocalUserDelete = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.delete", serverId: windowsServer.id, params: { userName: "Guest" } },
    });
    assert.equal(protectedLocalUserDelete.status, 400);

    const localUserCreate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.create", serverId: windowsServer.id, params: { userName: "nuevo.usuario", password: "ClaveSegura-1234!", description: "Cuenta de respaldo" } },
    });
    assert.equal(localUserCreate.status, 201);
    assert.equal(JSON.parse(localUserCreate.json.operation.planJson).before, "absent");
    assert.equal(JSON.parse(localUserCreate.json.operation.planJson).requested, "present");
    assert.equal(JSON.parse(localUserCreate.json.operation.paramsJson).password, "[redacted]");
    const storedLocalUserCreate = operations.get(localUserCreate.json.operation.id);
    assert.match(storedLocalUserCreate.paramsJson, /enc:v1:/);
    assert.doesNotMatch(storedLocalUserCreate.paramsJson, /ClaveSegura-1234!/);
    await approveCritical(app.locals.infrastructure, localUserCreate.json.operation.id);
    await drainOperations();
    const localUserCreated = await app.locals.infrastructure.getOperation(admin2, localUserCreate.json.operation.id);
    assert.equal(localUserCreated.status, "succeeded");
    assert.equal(JSON.parse(localUserCreated.result).observed, "present");
    assert.equal(JSON.parse(localUserCreated.paramsJson).password, "[redacted]");
    assert.ok(connector.calls.some((call) => call[0] === "createWindowsLocalUser" && call[1] === "nuevo.usuario" && call[2] === "Cuenta de respaldo"));

    connector.failNextLocalUserCreateAfterCreate(true);
    const failedLocalUserCreate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.create", serverId: windowsServer.id, params: { userName: "fallido.local", password: "OtraClave-1234!", description: "Temporal" } },
    });
    assert.equal(failedLocalUserCreate.status, 201);
    await approveCritical(app.locals.infrastructure, failedLocalUserCreate.json.operation.id);
    await drainOperations();
    const failedLocalUserCreateApproved = await app.locals.infrastructure.getOperation(admin2, failedLocalUserCreate.json.operation.id);
    assert.equal(failedLocalUserCreateApproved.status, "failed");
    assert.equal(JSON.parse(failedLocalUserCreateApproved.result).rollback, "succeeded");
    assert.equal(connector.calls.at(-1)[0], "removeWindowsLocalUser");
    assert.equal(connector.calls.at(-1)[1], "fallido.local");

    const localUserPassword = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.set_password", serverId: windowsServer.id, params: { userName: "nuevo.usuario", password: "NuevaClave-5678!" } },
    });
    assert.equal(localUserPassword.status, 201);
    assert.equal(JSON.parse(localUserPassword.json.operation.planJson).before, "present");
    assert.equal(JSON.parse(localUserPassword.json.operation.planJson).requested, "present");
    assert.equal(JSON.parse(localUserPassword.json.operation.paramsJson).password, "[redacted]");
    const storedLocalUserPassword = operations.get(localUserPassword.json.operation.id);
    assert.match(storedLocalUserPassword.paramsJson, /enc:v1:/);
    assert.doesNotMatch(storedLocalUserPassword.paramsJson, /NuevaClave-5678!/);
    await approveCritical(app.locals.infrastructure, localUserPassword.json.operation.id);
    await drainOperations();
    const localUserPasswordApproved = await app.locals.infrastructure.getOperation(admin2, localUserPassword.json.operation.id);
    assert.equal(localUserPasswordApproved.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "setWindowsLocalUserPassword" && call[1] === "nuevo.usuario"));
    const managementPassword = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.set_password", serverId: windowsServer.id, params: { userName: "fixture", password: "OtraClave-1234!" } },
    });
    assert.equal(managementPassword.status, 400);
    assert.match(managementPassword.json.error, /conector de gestión/);
    const missingLocalUserPassword = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.set_password", serverId: windowsServer.id, params: { userName: "no.existe", password: "OtraClave-1234!" } },
    });
    assert.equal(missingLocalUserPassword.status, 400);
    assert.match(missingLocalUserPassword.json.error, /no existe/);

    const localUserDescription = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.set_description", serverId: windowsServer.id, params: { userName: "operador", description: "Operador de turno" } },
    });
    assert.equal(localUserDescription.status, 201);
    assert.equal(JSON.parse(localUserDescription.json.operation.planJson).before, "Cuenta de prueba");
    assert.equal(JSON.parse(localUserDescription.json.operation.planJson).requested, "Operador de turno");
    await approveCritical(app.locals.infrastructure, localUserDescription.json.operation.id);
    await drainOperations();
    const localUserDescriptionApproved = await app.locals.infrastructure.getOperation(admin2, localUserDescription.json.operation.id);
    assert.equal(localUserDescriptionApproved.status, "succeeded");
    assert.equal(JSON.parse(localUserDescriptionApproved.result).observed, "Operador de turno");
    assert.ok(connector.calls.some((call) => call[0] === "setWindowsLocalUserDescription" && call[1] === "operador" && call[2] === "Operador de turno"));

    connector.failNextLocalUserDescription(true);
    const failedLocalUserDescription = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.set_description", serverId: windowsServer.id, params: { userName: "operador", description: "Otro texto" } },
    });
    assert.equal(failedLocalUserDescription.status, 201);
    await approveCritical(app.locals.infrastructure, failedLocalUserDescription.json.operation.id);
    await drainOperations();
    const failedLocalUserDescriptionApproved = await app.locals.infrastructure.getOperation(admin2, failedLocalUserDescription.json.operation.id);
    assert.equal(failedLocalUserDescriptionApproved.status, "failed");
    assert.equal(JSON.parse(failedLocalUserDescriptionApproved.result).rollback, "succeeded");
    assert.equal(connector.calls.at(-1)[0], "setWindowsLocalUserDescription");
    assert.equal(connector.calls.at(-1)[1], "operador");
    assert.equal(connector.calls.at(-1)[2], "Operador de turno");

    const localUserDelete = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.delete", serverId: windowsServer.id, params: { userName: "nuevo.usuario" } },
    });
    assert.equal(localUserDelete.status, 201);
    assert.equal(JSON.parse(localUserDelete.json.operation.planJson).before, "present");
    assert.equal(JSON.parse(localUserDelete.json.operation.planJson).requested, "absent");
    await approveCritical(app.locals.infrastructure, localUserDelete.json.operation.id);
    await drainOperations();
    const localUserDeleted = await app.locals.infrastructure.getOperation(admin2, localUserDelete.json.operation.id);
    assert.equal(localUserDeleted.status, "succeeded");
    assert.equal(JSON.parse(localUserDeleted.result).observed, "absent");
    assert.ok(connector.calls.some((call) => call[0] === "removeWindowsLocalUser" && call[1] === "nuevo.usuario"));
    const missingLocalUserDelete = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.delete", serverId: windowsServer.id, params: { userName: "nuevo.usuario" } },
    });
    assert.equal(missingLocalUserDelete.status, 400);
    assert.match(missingLocalUserDelete.json.error, /no existe/);
    const managementDelete = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.local_user.delete", serverId: windowsServer.id, params: { userName: "fixture" } },
    });
    assert.equal(managementDelete.status, 400);
    assert.match(managementDelete.json.error, /conector de gestión/);
    assert.doesNotMatch(JSON.stringify(audits), /ClaveSegura-1234!|NuevaClave-5678!|OtraClave-1234!/);

    const invalidStartMode = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.app_pool.set_start_mode", serverId: windowsServer.id, params: { appPoolName: "DefaultAppPool", startMode: "manual" } },
    });
    assert.equal(invalidStartMode.status, 400);
    const startModeChange = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.app_pool.set_start_mode", serverId: windowsServer.id, params: { appPoolName: "DefaultAppPool", startMode: "alwaysrunning" } },
    });
    assert.equal(startModeChange.status, 201);
    assert.equal(JSON.parse(startModeChange.json.operation.planJson).before, "ondemand");
    assert.equal(JSON.parse(startModeChange.json.operation.planJson).requested, "alwaysrunning");
    await approveCritical(app.locals.infrastructure, startModeChange.json.operation.id);
    await drainOperations();
    const startModeApproved = await app.locals.infrastructure.getOperation(admin2, startModeChange.json.operation.id);
    assert.equal(startModeApproved.status, "succeeded");
    assert.equal(JSON.parse(startModeApproved.result).observed, "alwaysrunning");
    assert.ok(connector.calls.some((call) => call[0] === "setIisAppPoolStartMode" && call[1] === "DefaultAppPool" && call[2] === "alwaysrunning"));

    const httpsBindingWithoutCert = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.binding.add", serverId: windowsServer.id, params: { siteName: "Default Web Site", protocol: "https", port: 8443 } },
    });
    assert.equal(httpsBindingWithoutCert.status, 400);
    const httpBindingWithCert = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.binding.add", serverId: windowsServer.id, params: { siteName: "Default Web Site", protocol: "http", port: 8080, certificateThumbprint: "C".repeat(40) } },
    });
    assert.equal(httpBindingWithCert.status, 400);
    const invalidBindingHost = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.binding.add", serverId: windowsServer.id, params: { siteName: "Default Web Site", protocol: "http", port: 8080, hostHeader: "bad host" } },
    });
    assert.equal(invalidBindingHost.status, 400);
    const criticalBindingPort = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.binding.add", serverId: windowsServer.id, params: { siteName: "Default Web Site", protocol: "http", port: 5986 } },
    });
    assert.equal(criticalBindingPort.status, 400);
    assert.match(criticalBindingPort.json.error, /puerto crítico/);

    const addHttpBinding = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.binding.add", serverId: windowsServer.id, params: { siteName: "Default Web Site", protocol: "http", port: 8080, hostHeader: "App.Example.Test" } },
    });
    assert.equal(addHttpBinding.status, 201);
    assert.equal(JSON.parse(addHttpBinding.json.operation.planJson).before, "absent");
    assert.equal(JSON.parse(addHttpBinding.json.operation.planJson).requested, "present");
    await approveCritical(app.locals.infrastructure, addHttpBinding.json.operation.id);
    await drainOperations();
    const httpBindingAdded = await app.locals.infrastructure.getOperation(admin2, addHttpBinding.json.operation.id);
    assert.equal(httpBindingAdded.status, "succeeded");
    assert.equal(JSON.parse(httpBindingAdded.result).observed, "present");
    assert.ok(connector.calls.some((call) => call[0] === "addIisBinding" && call[1] === "Default Web Site" && call[2] === "http" && call[3] === 8080 && call[4] === "app.example.test" && call[5] === null));
    const duplicateHttpBinding = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.binding.add", serverId: windowsServer.id, params: { siteName: "Default Web Site", protocol: "http", port: 8080, hostHeader: "app.example.test" } },
    });
    assert.equal(duplicateHttpBinding.status, 400);
    assert.match(duplicateHttpBinding.json.error, /Ya existe un binding/);

    const testBindingCertificate = "C".repeat(40);
    const addHttpsBinding = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: {
        operationId: "windows.iis.binding.add",
        serverId: windowsServer.id,
        params: {
          siteName: "Default Web Site",
          protocol: "https",
          port: 8443,
          hostHeader: "secure.example.test",
          certificateThumbprint: testBindingCertificate.toLowerCase(),
        },
      },
    });
    assert.equal(addHttpsBinding.status, 201);
    await approveCritical(app.locals.infrastructure, addHttpsBinding.json.operation.id);
    await drainOperations();
    const httpsBindingAdded = await app.locals.infrastructure.getOperation(admin2, addHttpsBinding.json.operation.id);
    assert.equal(httpsBindingAdded.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "addIisBinding" && call[2] === "https" && call[3] === 8443 && call[5] === testBindingCertificate));

    const removeHttpBinding = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.binding.remove", serverId: windowsServer.id, params: { siteName: "Default Web Site", protocol: "http", port: 8080, hostHeader: "app.example.test" } },
    });
    assert.equal(removeHttpBinding.status, 201);
    assert.equal(JSON.parse(removeHttpBinding.json.operation.planJson).before, "present");
    assert.equal(JSON.parse(removeHttpBinding.json.operation.planJson).requested, "absent");
    await approveCritical(app.locals.infrastructure, removeHttpBinding.json.operation.id);
    await drainOperations();
    const httpBindingRemoved = await app.locals.infrastructure.getOperation(admin2, removeHttpBinding.json.operation.id);
    assert.equal(httpBindingRemoved.status, "succeeded");
    assert.equal(JSON.parse(httpBindingRemoved.result).observed, "absent");
    assert.ok(connector.calls.some((call) => call[0] === "removeIisBinding" && call[2] === "http" && call[3] === 8080));
    const missingBindingRemove = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.binding.remove", serverId: windowsServer.id, params: { siteName: "Default Web Site", protocol: "http", port: 8080, hostHeader: "app.example.test" } },
    });
    assert.equal(missingBindingRemove.status, 400);
    assert.match(missingBindingRemove.json.error, /no existe/);

    connector.failNextIisBindingRemove(true);
    const failedRemoveHttpsBinding = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.iis.binding.remove", serverId: windowsServer.id, params: { siteName: "Default Web Site", protocol: "https", port: 8443, hostHeader: "secure.example.test" } },
    });
    assert.equal(failedRemoveHttpsBinding.status, 201);
    await approveCritical(app.locals.infrastructure, failedRemoveHttpsBinding.json.operation.id);
    await drainOperations();
    const failedHttpsBindingRemoved = await app.locals.infrastructure.getOperation(admin2, failedRemoveHttpsBinding.json.operation.id);
    assert.equal(failedHttpsBindingRemoved.status, "failed");
    assert.equal(JSON.parse(failedHttpsBindingRemoved.result).rollback, "succeeded");
    assert.equal(connector.calls.at(-1)[0], "addIisBinding");
    assert.equal(connector.calls.at(-1)[2], "https");
    assert.equal(connector.calls.at(-1)[3], 8443);
    assert.equal(connector.calls.at(-1)[5], testBindingCertificate);

    const invalidSysctl = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.sysctl.set", serverId: linuxServer.id, params: { key: "kernel.randomize_va_space", value: "1" } },
    });
    assert.equal(invalidSysctl.status, 400);
    const outOfRangeSysctl = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.sysctl.set", serverId: linuxServer.id, params: { key: "vm.swappiness", value: "101" } },
    });
    assert.equal(outOfRangeSysctl.status, 400);
    const invalidUnit = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.systemd.unit.set_enabled", serverId: linuxServer.id, params: { unitName: "nginx", enabled: false } },
    });
    assert.equal(invalidUnit.status, 400);
    const linuxOnWindows = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.sysctl.set", serverId: windowsServer.id, params: { key: "vm.swappiness", value: "10" } },
    });
    assert.equal(linuxOnWindows.status, 400);

    const sysctlRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.sysctl.set", serverId: linuxServer.id, params: { key: "vm.swappiness", value: "10" } },
    });
    assert.equal(sysctlRequest.status, 201);
    assert.equal(JSON.parse(sysctlRequest.json.operation.planJson).before, "60");
    assert.equal(JSON.parse(sysctlRequest.json.operation.planJson).requested, "10");
    const sysctlApproved = await request(`/api/operations/${sysctlRequest.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(sysctlApproved.status, 200);
    assert.equal(sysctlApproved.json.operation.status, "succeeded");
    assert.deepEqual(JSON.parse(sysctlApproved.json.operation.result), {
      operationId: "linux.sysctl.set",
      auditRef: `operation:${sysctlRequest.json.operation.id}`,
      status: "succeeded",
      summary: "Cambiar vm.swappiness a 10",
      target: "sysctl:vm.swappiness",
      changes: { before: "60", requested: "10", observed: "10" },
      before: "60",
      requested: "10",
      observed: "10",
      verified: true,
      truncated: false,
    });

    const systemdRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.systemd.unit.set_enabled", serverId: linuxServer.id, params: { unitName: "nginx.service", enabled: false } },
    });
    assert.equal(systemdRequest.status, 201);
    assert.equal(JSON.parse(systemdRequest.json.operation.planJson).before, true);
    const systemdApproved = await request(`/api/operations/${systemdRequest.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(systemdApproved.status, 200);
    assert.equal(systemdApproved.json.operation.status, "succeeded");
    assert.equal(JSON.parse(systemdApproved.json.operation.result).enabled, false);
    assert.ok(connector.calls.some((call) => call[0] === "setSystemdUnitEnabled" && call[1] === "nginx.service" && call[2] === false));

    connector.failNextSystemdSet(true);
    const failingSystemd = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.systemd.unit.set_enabled", serverId: linuxServer.id, params: { unitName: "nginx.service", enabled: true } },
    });
    const failedSystemd = await request(`/api/operations/${failingSystemd.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(failedSystemd.status, 200);
    assert.equal(failedSystemd.json.operation.status, "failed");
    const failedSystemdPayload = JSON.parse(failedSystemd.json.operation.result);
    assert.equal(failedSystemdPayload.rollback, "succeeded");
    assert.equal(failedSystemdPayload.before, false);
    assert.equal(failedSystemdPayload.requested, true);
    assert.equal(connector.calls.filter((call) => call[0] === "setSystemdUnitEnabled" && call[1] === "nginx.service" && call[2] === false).length, 2);

    const invalidAction = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.systemd.unit.set_active", serverId: linuxServer.id, params: { unitName: "nginx.service", action: "mask" } },
    });
    assert.equal(invalidAction.status, 400);
    const restartRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.systemd.unit.set_active", serverId: linuxServer.id, params: { unitName: "nginx.service", action: "restart" } },
    });
    assert.equal(restartRequest.status, 201);
    const restartPlan = JSON.parse(restartRequest.json.operation.planJson);
    assert.equal(restartPlan.before, true);
    assert.equal(restartPlan.requested, true);
    const restartApproved = await request(`/api/operations/${restartRequest.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(restartApproved.status, 200);
    assert.equal(restartApproved.json.operation.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "setSystemdUnitActive" && call[1] === "nginx.service" && call[2] === "restart"));

    connector.failNextSystemdActiveSet(true);
    const failingRestart = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.systemd.unit.set_active", serverId: linuxServer.id, params: { unitName: "nginx.service", action: "restart" } },
    });
    const failedRestart = await request(`/api/operations/${failingRestart.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(failedRestart.status, 200);
    assert.equal(failedRestart.json.operation.status, "failed");
    assert.equal(JSON.parse(failedRestart.json.operation.result).rollback, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "setSystemdUnitActive" && call[1] === "nginx.service" && call[2] === "start"));

    const invalidFirewallPort = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.firewall.port.allow", serverId: linuxServer.id, params: { port: 70000, protocol: "tcp" } },
    });
    assert.equal(invalidFirewallPort.status, 400);
    const invalidFirewallProtocol = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.firewall.port.allow", serverId: linuxServer.id, params: { port: 8080, protocol: "icmp" } },
    });
    assert.equal(invalidFirewallProtocol.status, 400);

    connector.setLinuxFirewallState({ backend: "ufw", active: true, present: false });
    const firewallAllowRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.firewall.port.allow", serverId: linuxServer.id, params: { port: 8080, protocol: "tcp" } },
    });
    assert.equal(firewallAllowRequest.status, 201);
    const firewallAllowPlan = JSON.parse(firewallAllowRequest.json.operation.planJson);
    assert.equal(firewallAllowPlan.before, "absent");
    assert.equal(firewallAllowPlan.requested, "present");
    assert.equal(firewallAllowPlan.target, "firewall:tcp:8080");
    const firewallAllowApproved = await approveSingleAndDrain(firewallAllowRequest.json.operation.id);
    assert.equal(firewallAllowApproved.status, "succeeded");
    const firewallAllowResult = JSON.parse(firewallAllowApproved.result);
    assert.equal(firewallAllowResult.status, "succeeded");
    assert.equal(firewallAllowResult.changes.before, "absent");
    assert.equal(firewallAllowResult.changes.requested, "present");
    assert.equal(firewallAllowResult.changes.observed, "present");
    assert.equal(firewallAllowResult.verified, true);
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxFirewallPortState" && call[1] === 8080 && call[2] === "tcp" && call[3] === true));

    const duplicateFirewallAllow = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.firewall.port.allow", serverId: linuxServer.id, params: { port: 8080, protocol: "tcp" } },
    });
    assert.equal(duplicateFirewallAllow.status, 400);

    const firewallRemoveRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.firewall.port.remove", serverId: linuxServer.id, params: { port: 8080, protocol: "tcp" } },
    });
    assert.equal(firewallRemoveRequest.status, 201);
    const firewallRemovePlan = JSON.parse(firewallRemoveRequest.json.operation.planJson);
    assert.equal(firewallRemovePlan.before, "present");
    assert.equal(firewallRemovePlan.requested, "absent");
    const firewallRemoveApproved = await approveSingleAndDrain(firewallRemoveRequest.json.operation.id);
    assert.equal(firewallRemoveApproved.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxFirewallPortState" && call[1] === 8080 && call[2] === "tcp" && call[3] === false));

    connector.setLinuxFirewallState({ present: true });
    const sshFirewallRemove = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.firewall.port.remove", serverId: linuxServer.id, params: { port: 22, protocol: "tcp" } },
    });
    assert.equal(sshFirewallRemove.status, 400);
    assert.match(sshFirewallRemove.json.error, /SSH/);

    connector.setLinuxFirewallState({ active: false, present: false });
    const inactiveFirewallAllow = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.firewall.port.allow", serverId: linuxServer.id, params: { port: 8081, protocol: "tcp" } },
    });
    assert.equal(inactiveFirewallAllow.status, 400);
    assert.match(inactiveFirewallAllow.json.error, /no est.*activo/);
    connector.setLinuxFirewallState({ active: true });

    connector.failNextLinuxFirewallSet(true);
    const failingFirewallAllow = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.firewall.port.allow", serverId: linuxServer.id, params: { port: 9090, protocol: "tcp" } },
    });
    assert.equal(failingFirewallAllow.status, 201);
    const failedFirewallAllow = await approveSingleAndDrain(failingFirewallAllow.json.operation.id);
    assert.equal(failedFirewallAllow.status, "failed");
    assert.equal(JSON.parse(failedFirewallAllow.result).rollback, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxFirewallPortState" && call[1] === 9090 && call[3] === false));

    const invalidPackageName = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.install", serverId: linuxServer.id, params: { packageName: "../tree" } },
    });
    assert.equal(invalidPackageName.status, 400);
    const packageNotAllowed = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.install", serverId: linuxServer.id, params: { packageName: "openssh-server" } },
    });
    assert.equal(packageNotAllowed.status, 400);
    assert.match(packageNotAllowed.json.error, /allowlist/);

    const packageInstallRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.install", serverId: linuxServer.id, params: { packageName: "tree" } },
    });
    assert.equal(packageInstallRequest.status, 201);
    const packageInstallPlan = JSON.parse(packageInstallRequest.json.operation.planJson);
    assert.equal(packageInstallPlan.before, "absent");
    assert.equal(packageInstallPlan.requested, "installed");
    assert.equal(packageInstallPlan.target, "package:tree");
    const packageInstalled = await approveSingleAndDrain(packageInstallRequest.json.operation.id);
    assert.equal(packageInstalled.status, "succeeded");
    const packageInstalledResult = JSON.parse(packageInstalled.result);
    assert.equal(packageInstalledResult.status, "succeeded");
    assert.equal(packageInstalledResult.verified, true);
    assert.equal(packageInstalledResult.packageManager, "apt");
    assert.equal(packageInstalledResult.changes.observed, "installed");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxPackageState" && call[1] === "tree" && call[2] === true));

    const duplicatePackageInstall = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.install", serverId: linuxServer.id, params: { packageName: "tree" } },
    });
    assert.equal(duplicatePackageInstall.status, 400);
    assert.match(duplicatePackageInstall.json.error, /ya está instalado/);

    connector.failNextLinuxPackageSet(true);
    const failingPackageInstall = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.install", serverId: linuxServer.id, params: { packageName: "zip" } },
    });
    assert.equal(failingPackageInstall.status, 201);
    const failedPackageInstall = await approveSingleAndDrain(failingPackageInstall.json.operation.id);
    assert.equal(failedPackageInstall.status, "failed");
    assert.equal(JSON.parse(failedPackageInstall.result).rollback, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxPackageState" && call[1] === "zip" && call[2] === false));

    const packageRemoveRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.remove", serverId: linuxServer.id, params: { packageName: "tree" } },
    });
    assert.equal(packageRemoveRequest.status, 201);
    const packageRemovePlan = JSON.parse(packageRemoveRequest.json.operation.planJson);
    assert.equal(packageRemovePlan.before, "installed");
    assert.equal(packageRemovePlan.requested, "absent");
    assert.equal(packageRemovePlan.requiredApprovals, 2);
    const packageRemoved = await approveCriticalAndDrain(packageRemoveRequest.json.operation.id);
    assert.equal(packageRemoved.status, "succeeded");
    assert.equal(JSON.parse(packageRemoved.result).verified, true);
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxPackageState" && call[1] === "tree" && call[2] === false));
    const missingPackageRemove = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.remove", serverId: linuxServer.id, params: { packageName: "tree" } },
    });
    assert.equal(missingPackageRemove.status, 400);
    assert.match(missingPackageRemove.json.error, /no está instalado/);

    connector.setLinuxSecurityUpdatesForTest([
      { name: "openssl", currentVersion: "3.0.0-1", availableVersion: "3.0.1-1", repository: "Ubuntu:24.04/noble-security" },
    ]);
    const securityPreview = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.update_security", serverId: linuxServer.id, params: {} },
    });
    assert.equal(securityPreview.status, 200);
    assert.equal(securityPreview.json.preview.before, "pending");
    assert.equal(securityPreview.json.preview.requested, "up_to_date");
    const securityRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.update_security", serverId: linuxServer.id, params: {} },
    });
    assert.equal(securityRequest.status, 201);
    assert.equal(JSON.parse(securityRequest.json.operation.planJson).requiredApprovals, 2);
    const securityApplied = await approveCriticalAndDrain(securityRequest.json.operation.id);
    assert.equal(securityApplied.status, "succeeded");
    const packageSecurityResult = JSON.parse(securityApplied.result);
    assert.equal(packageSecurityResult.verified, true);
    assert.equal(packageSecurityResult.remainingSecurityUpdates, 0);
    assert.ok(connector.calls.some((call) => call[0] === "applyLinuxSecurityUpdates"));
    const securityNothingPending = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.update_security", serverId: linuxServer.id, params: {} },
    });
    assert.equal(securityNothingPending.status, 400);
    assert.match(securityNothingPending.json.error, /No hay actualizaciones de seguridad pendientes/);

    connector.setLinuxSecurityUpdatesForTest([
      { name: "curl", currentVersion: "8.0", availableVersion: "8.1", repository: "noble-security" },
    ]);
    connector.failNextLinuxSecurityApply(true);
    const failingSecurityRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.update_security", serverId: linuxServer.id, params: {} },
    });
    assert.equal(failingSecurityRequest.status, 201);
    const failedSecurity = await approveCriticalAndDrain(failingSecurityRequest.json.operation.id);
    assert.equal(failedSecurity.status, "failed");
    assert.equal(JSON.parse(failedSecurity.result).rollback, "not_supported");
    connector.setLinuxSecurityUpdatesForTest([]);

    connector.setLinuxPackageCachePopulated(true);
    const cachePreview = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.clean_cache", serverId: linuxServer.id, params: {} },
    });
    assert.equal(cachePreview.status, 200);
    assert.equal(cachePreview.json.preview.before, "populated");
    assert.equal(cachePreview.json.preview.requested, "empty");
    const cacheRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.clean_cache", serverId: linuxServer.id, params: {} },
    });
    assert.equal(cacheRequest.status, 201);
    const cacheCleaned = await approveSingleAndDrain(cacheRequest.json.operation.id);
    assert.equal(cacheCleaned.status, "succeeded");
    assert.equal(JSON.parse(cacheCleaned.result).packageManager, "apt");
    assert.ok(connector.calls.some((call) => call[0] === "cleanLinuxPackageCache"));
    const cacheAlreadyEmpty = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.package.clean_cache", serverId: linuxServer.id, params: {} },
    });
    assert.equal(cacheAlreadyEmpty.status, 400);
    assert.match(cacheAlreadyEmpty.json.error, /ya está vacía/);

    const reservedUser = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.user.create", serverId: linuxServer.id, params: { userName: "root" } },
    });
    assert.equal(reservedUser.status, 400);

    const userCreateRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.user.create", serverId: linuxServer.id, params: { userName: "nuevo_demo", shell: "/bin/sh", createHome: true } },
    });
    assert.equal(userCreateRequest.status, 201);
    const userCreatePlan = JSON.parse(userCreateRequest.json.operation.planJson);
    assert.equal(userCreatePlan.before, "absent");
    assert.equal(userCreatePlan.requested, "present");
    const userCreated = await approveSingleAndDrain(userCreateRequest.json.operation.id);
    assert.equal(userCreated.status, "succeeded");
    assert.equal(JSON.parse(userCreated.result).verified, true);
    assert.ok(connector.calls.some((call) => call[0] === "createLinuxUser" && call[1] === "nuevo_demo" && call[2] === "/bin/sh" && call[3] === true));

    const duplicateUserCreate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.user.create", serverId: linuxServer.id, params: { userName: "nuevo_demo" } },
    });
    assert.equal(duplicateUserCreate.status, 400);
    assert.match(duplicateUserCreate.json.error, /ya existe/);

    const shellRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.user.set_shell", serverId: linuxServer.id, params: { userName: "operador_demo", shell: "/usr/sbin/nologin" } },
    });
    assert.equal(shellRequest.status, 201);
    assert.equal(JSON.parse(shellRequest.json.operation.planJson).before, "/bin/bash");
    const shellChanged = await approveSingleAndDrain(shellRequest.json.operation.id);
    assert.equal(shellChanged.status, "succeeded");
    assert.equal(JSON.parse(shellChanged.result).observed, "/usr/sbin/nologin");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxUserShell" && call[1] === "operador_demo" && call[2] === "/usr/sbin/nologin"));

    const lockRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.user.set_locked", serverId: linuxServer.id, params: { userName: "operador_demo", locked: true } },
    });
    assert.equal(lockRequest.status, 201);
    assert.equal(JSON.parse(lockRequest.json.operation.planJson).before, "unlocked");
    const userLocked = await approveSingleAndDrain(lockRequest.json.operation.id);
    assert.equal(userLocked.status, "succeeded");
    assert.equal(JSON.parse(userLocked.result).observed, "locked");
    const duplicateLock = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.user.set_locked", serverId: linuxServer.id, params: { userName: "operador_demo", locked: true } },
    });
    assert.equal(duplicateLock.status, 400);
    assert.match(duplicateLock.json.error, /ya está bloqueado/);

    const groupCreateRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.group.create", serverId: linuxServer.id, params: { groupName: "operadores_demo" } },
    });
    assert.equal(groupCreateRequest.status, 201);
    const groupCreated = await approveSingleAndDrain(groupCreateRequest.json.operation.id);
    assert.equal(groupCreated.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "createLinuxGroup" && call[1] === "operadores_demo"));

    const memberAddRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.group.member.add", serverId: linuxServer.id, params: { groupName: "operadores_demo", userName: "operador_demo" } },
    });
    assert.equal(memberAddRequest.status, 201);
    const memberAdded = await approveSingleAndDrain(memberAddRequest.json.operation.id);
    assert.equal(memberAdded.status, "succeeded");
    assert.equal(JSON.parse(memberAdded.result).observed, "member");
    const duplicateMemberAdd = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.group.member.add", serverId: linuxServer.id, params: { groupName: "operadores_demo", userName: "operador_demo" } },
    });
    assert.equal(duplicateMemberAdd.status, 400);
    assert.match(duplicateMemberAdd.json.error, /ya pertenece/);

    const memberRemoveRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.group.member.remove", serverId: linuxServer.id, params: { groupName: "operadores_demo", userName: "operador_demo" } },
    });
    assert.equal(memberRemoveRequest.status, 201);
    const memberRemoved = await approveSingleAndDrain(memberRemoveRequest.json.operation.id);
    assert.equal(memberRemoved.status, "succeeded");
    assert.equal(JSON.parse(memberRemoved.result).observed, "not_member");

    const groupDeleteRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.group.delete", serverId: linuxServer.id, params: { groupName: "operadores_demo" } },
    });
    assert.equal(groupDeleteRequest.status, 201);
    assert.equal(JSON.parse(groupDeleteRequest.json.operation.planJson).requiredApprovals, 2);
    const groupDeleted = await approveCriticalAndDrain(groupDeleteRequest.json.operation.id);
    assert.equal(groupDeleted.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "deleteLinuxGroup" && call[1] === "operadores_demo"));

    const userDeleteRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.user.delete", serverId: linuxServer.id, params: { userName: "nuevo_demo", removeHome: true } },
    });
    assert.equal(userDeleteRequest.status, 201);
    assert.equal(JSON.parse(userDeleteRequest.json.operation.planJson).requiredApprovals, 2);
    const userDeleted = await approveCriticalAndDrain(userDeleteRequest.json.operation.id);
    assert.equal(userDeleted.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "deleteLinuxUser" && call[1] === "nuevo_demo" && call[2] === true));

    const blockedPasswordAuth = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.ssh.directive.set", serverId: linuxServer.id, params: { directive: "passwordauthentication", value: "no" } },
    });
    assert.equal(blockedPasswordAuth.status, 400);
    assert.match(blockedPasswordAuth.json.error, /usa contraseña/);

    const sshPreview = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.ssh.directive.set", serverId: linuxServer.id, params: { directive: "maxauthtries", value: "3" } },
    });
    assert.equal(sshPreview.status, 200);
    assert.equal(sshPreview.json.preview.before, "6");
    assert.equal(sshPreview.json.preview.requested, "3");
    const sshRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.ssh.directive.set", serverId: linuxServer.id, params: { directive: "maxauthtries", value: "3" } },
    });
    assert.equal(sshRequest.status, 201);
    assert.equal(JSON.parse(sshRequest.json.operation.planJson).requiredApprovals, 2);
    const sshChanged = await approveCriticalAndDrain(sshRequest.json.operation.id);
    assert.equal(sshChanged.status, "succeeded");
    const sshResult = JSON.parse(sshChanged.result);
    assert.equal(sshResult.verified, true);
    assert.equal(sshResult.sshDirective, "maxauthtries");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxSshDropIn" && call[1] === "maxauthtries" && call[2] === "maxauthtries 3\n"));
    const duplicateSsh = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.ssh.directive.set", serverId: linuxServer.id, params: { directive: "maxauthtries", value: "3" } },
    });
    assert.equal(duplicateSsh.status, 400);
    assert.match(duplicateSsh.json.error, /ya tiene ese valor/);

    const testPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl operador@ejemplo";
    const keyAddPreview = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.ssh.authorized_key.add", serverId: linuxServer.id, params: { userName: "operador_demo", publicKey: testPublicKey } },
    });
    assert.equal(keyAddPreview.status, 200);
    assert.equal(keyAddPreview.json.preview.before, "absent");
    assert.equal(keyAddPreview.json.preview.requested, "present");
    const keyAddRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.ssh.authorized_key.add", serverId: linuxServer.id, params: { userName: "operador_demo", publicKey: testPublicKey } },
    });
    assert.equal(keyAddRequest.status, 201);
    const keyAdded = await approveSingleAndDrain(keyAddRequest.json.operation.id);
    assert.equal(keyAdded.status, "succeeded");
    assert.equal(JSON.parse(keyAdded.result).authorizedKeysFile, "/home/operador_demo/.ssh/authorized_keys");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxAuthorizedKey" && call[1] === "operador_demo" && call[2] === true));
    const duplicateKeyAdd = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.ssh.authorized_key.add", serverId: linuxServer.id, params: { userName: "operador_demo", publicKey: testPublicKey } },
    });
    assert.equal(duplicateKeyAdd.status, 400);
    assert.match(duplicateKeyAdd.json.error, /ya está autorizada/);
    const keyRemoveRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.ssh.authorized_key.remove", serverId: linuxServer.id, params: { userName: "operador_demo", publicKey: testPublicKey } },
    });
    assert.equal(keyRemoveRequest.status, 201);
    const keyRemoved = await approveSingleAndDrain(keyRemoveRequest.json.operation.id);
    assert.equal(keyRemoved.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxAuthorizedKey" && call[1] === "operador_demo" && call[2] === false));
    const missingKeyRemove = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.ssh.authorized_key.remove", serverId: linuxServer.id, params: { userName: "operador_demo", publicKey: testPublicKey } },
    });
    assert.equal(missingKeyRemove.status, 400);
    assert.match(missingKeyRemove.json.error, /no está autorizada/);

    const sudoersTemplateRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.sudoers.template.set", serverId: linuxServer.id, params: { template: "service_status", groupName: "equipo_demo", enabled: true } },
    });
    assert.equal(sudoersTemplateRequest.status, 201);
    assert.equal(JSON.parse(sudoersTemplateRequest.json.operation.planJson).requiredApprovals, 2);
    const sudoersApplied = await approveCriticalAndDrain(sudoersTemplateRequest.json.operation.id);
    assert.equal(sudoersApplied.status, "succeeded");
    assert.equal(JSON.parse(sudoersApplied.result).sudoersFile, "/etc/sudoers.d/infraops-service_status-equipo_demo");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxSudoersTemplate" && call[1] === "service_status" && call[2] === "equipo_demo" && call[3] === true));
    const duplicateSudoersTemplate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.sudoers.template.set", serverId: linuxServer.id, params: { template: "service_status", groupName: "equipo_demo", enabled: true } },
    });
    assert.equal(duplicateSudoersTemplate.status, 400);
    assert.match(duplicateSudoersTemplate.json.error, /ya está aplicada/);
    const sudoersRemoveRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.sudoers.template.set", serverId: linuxServer.id, params: { template: "service_status", groupName: "equipo_demo", enabled: false } },
    });
    assert.equal(sudoersRemoveRequest.status, 201);
    const sudoersRemoved = await approveCriticalAndDrain(sudoersRemoveRequest.json.operation.id);
    assert.equal(sudoersRemoved.status, "succeeded");
    assert.equal(JSON.parse(sudoersRemoved.result).observed, "absent");

    const webPreview = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.service.reload", serverId: linuxServer.id, params: { service: "nginx", action: "reload" } },
    });
    assert.equal(webPreview.status, 200);
    assert.equal(webPreview.json.preview.before, "ready");
    assert.equal(webPreview.json.preview.requested, "ready");
    const webReloadRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.service.reload", serverId: linuxServer.id, params: { service: "nginx", action: "reload" } },
    });
    assert.equal(webReloadRequest.status, 201);
    const webReloaded = await approveSingleAndDrain(webReloadRequest.json.operation.id);
    assert.equal(webReloaded.status, "succeeded");
    const webReloadedResult = JSON.parse(webReloaded.result);
    assert.equal(webReloadedResult.verified, true);
    assert.equal(webReloadedResult.webService, "nginx");
    assert.equal(webReloadedResult.configTestOk, true);
    assert.ok(connector.calls.some((call) => call[0] === "applyLinuxWebServiceAction" && call[1] === "nginx" && call[2] === "reload"));

    connector.setLinuxWebConfigTestOk(false);
    const invalidWebConfig = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.service.reload", serverId: linuxServer.id, params: { service: "nginx", action: "reload" } },
    });
    assert.equal(invalidWebConfig.status, 400);
    assert.match(invalidWebConfig.json.error, /configuración de nginx no es válida/);
    connector.setLinuxWebConfigTestOk(true);

    connector.failNextLinuxWebAction(true);
    const failingWebReloadRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.service.reload", serverId: linuxServer.id, params: { service: "nginx", action: "reload" } },
    });
    assert.equal(failingWebReloadRequest.status, 201);
    const failedWebReload = await approveSingleAndDrain(failingWebReloadRequest.json.operation.id);
    assert.equal(failedWebReload.status, "failed");
    assert.equal(JSON.parse(failedWebReload.result).rollback, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "applyLinuxWebServiceAction" && call[1] === "nginx" && call[2] === "restart"));

    const prepareWebRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.service.prepare", serverId: linuxServer.id, params: { service: "apache2", port: 8080 } },
    });
    assert.equal(prepareWebRequest.status, 201);
    assert.equal(JSON.parse(prepareWebRequest.json.operation.planJson).requiredApprovals, 2);
    const preparedWeb = await approveCriticalAndDrain(prepareWebRequest.json.operation.id);
    assert.equal(preparedWeb.status, "succeeded");
    assert.ok(connector.calls.some((call) => call[0] === "prepareLinuxWebService" && call[1] === "apache2" && call[2] === 8080));
    const invalidNginxPrepare = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.service.prepare", serverId: linuxServer.id, params: { service: "nginx", port: 8081 } },
    });
    assert.equal(invalidNginxPrepare.status, 400);
    assert.match(invalidNginxPrepare.json.error, /puerto 80/);

    const siteDisableRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.site.set_enabled", serverId: linuxServer.id, params: { webServer: "nginx", siteName: "default", enabled: false } },
    });
    assert.equal(siteDisableRequest.status, 201);
    assert.equal(JSON.parse(siteDisableRequest.json.operation.planJson).before, "enabled");
    assert.equal(JSON.parse(siteDisableRequest.json.operation.planJson).requested, "disabled");
    const siteDisabled = await approveSingleAndDrain(siteDisableRequest.json.operation.id);
    assert.equal(siteDisabled.status, "succeeded");
    assert.equal(JSON.parse(siteDisabled.result).observed, "disabled");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxWebSiteEnabled" && call[1] === "nginx" && call[2] === "default" && call[3] === false));
    const duplicateSiteDisable = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.site.set_enabled", serverId: linuxServer.id, params: { webServer: "nginx", siteName: "default", enabled: false } },
    });
    assert.equal(duplicateSiteDisable.status, 400);
    assert.match(duplicateSiteDisable.json.error, /ya está deshabilitado/);
    const missingSite = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.site.set_enabled", serverId: linuxServer.id, params: { webServer: "nginx", siteName: "no_existe", enabled: true } },
    });
    assert.equal(missingSite.status, 400);
    assert.match(missingSite.json.error, /no existe en sites-available/);
    const siteEnableRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.site.set_enabled", serverId: linuxServer.id, params: { webServer: "nginx", siteName: "default", enabled: true } },
    });
    assert.equal(siteEnableRequest.status, 201);
    const siteEnabled = await approveSingleAndDrain(siteEnableRequest.json.operation.id);
    assert.equal(siteEnabled.status, "succeeded");
    assert.equal(JSON.parse(siteEnabled.result).observed, "enabled");

    const siteCreatePreview = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.site.create", serverId: linuxServer.id, params: { webServer: "nginx", siteName: "infraops_demo", port: 8081, serverName: "_", documentRoot: "/var/www/infraops-demo" } },
    });
    assert.equal(siteCreatePreview.status, 200);
    assert.equal(siteCreatePreview.json.preview.before, "absent");
    assert.equal(siteCreatePreview.json.preview.requested, "present");
    const siteOutsideRoot = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.site.create", serverId: linuxServer.id, params: { webServer: "nginx", siteName: "infraops_demo", port: 8081, serverName: "_", documentRoot: "/root/fuera" } },
    });
    assert.equal(siteOutsideRoot.status, 400);
    assert.match(siteOutsideRoot.json.error, /no está permitida/);
    const siteCreateRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.site.create", serverId: linuxServer.id, params: { webServer: "nginx", siteName: "infraops_demo", port: 8081, serverName: "_", documentRoot: "/var/www/infraops-demo" } },
    });
    assert.equal(siteCreateRequest.status, 201);
    const siteCreated = await approveSingleAndDrain(siteCreateRequest.json.operation.id);
    assert.equal(siteCreated.status, "succeeded");
    const siteCreatedResult = JSON.parse(siteCreated.result);
    assert.equal(siteCreatedResult.siteFile, "/etc/nginx/sites-available/infraops_demo");
    assert.equal(siteCreatedResult.webServer, "nginx");
    assert.ok(connector.calls.some((call) => call[0] === "createLinuxWebSite" && call[1] === "nginx" && call[2] === "infraops_demo" && call[3] === 8081 && call[5] === "/var/www/infraops-demo"));
    const duplicateSiteCreate = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.site.create", serverId: linuxServer.id, params: { webServer: "nginx", siteName: "infraops_demo", port: 8081, serverName: "_", documentRoot: "/var/www/infraops-demo" } },
    });
    assert.equal(duplicateSiteCreate.status, 400);
    assert.match(duplicateSiteCreate.json.error, /ya existe en sites-available/);
    const siteDeleteRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.site.delete", serverId: linuxServer.id, params: { webServer: "nginx", siteName: "infraops_demo" } },
    });
    assert.equal(siteDeleteRequest.status, 201);
    assert.equal(JSON.parse(siteDeleteRequest.json.operation.planJson).requiredApprovals, 2);
    const siteDeleted = await approveCriticalAndDrain(siteDeleteRequest.json.operation.id);
    assert.equal(siteDeleted.status, "succeeded");
    assert.equal(JSON.parse(siteDeleted.result).observed, "absent");
    assert.ok(connector.calls.some((call) => call[0] === "removeLinuxWebSite" && call[1] === "nginx" && call[2] === "infraops_demo"));
    const missingSiteDelete = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.web.site.delete", serverId: linuxServer.id, params: { webServer: "nginx", siteName: "infraops_demo" } },
    });
    assert.equal(missingSiteDelete.status, 400);
    assert.match(missingSiteDelete.json.error, /no existe en sites-available/);

    connector.setLinuxPowerState({ scheduled: false, action: null, scheduledAt: null });
    const linuxPowerScheduleRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.power.schedule", serverId: linuxServer.id, params: { action: "restart", delaySeconds: 300 } },
    });
    assert.equal(linuxPowerScheduleRequest.status, 201);
    assert.equal(JSON.parse(linuxPowerScheduleRequest.json.operation.planJson).requiredApprovals, 2);
    const linuxPowerScheduled = await approveCriticalAndDrain(linuxPowerScheduleRequest.json.operation.id);
    assert.equal(linuxPowerScheduled.status, "succeeded");
    const linuxPowerScheduledResult = JSON.parse(linuxPowerScheduled.result);
    assert.equal(linuxPowerScheduledResult.powerAction, "restart");
    assert.ok(linuxPowerScheduledResult.scheduledFor);
    assert.ok(connector.calls.some((call) => call[0] === "scheduleLinuxPower" && call[1] === "restart" && call[2] === 300));
    const linuxDuplicatePowerSchedule = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.power.schedule", serverId: linuxServer.id, params: { action: "shutdown", delaySeconds: 60 } },
    });
    assert.equal(linuxDuplicatePowerSchedule.status, 400);
    assert.match(linuxDuplicatePowerSchedule.json.error, /Ya existe una acción de energía programada/);
    const linuxPowerCancelRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.power.cancel", serverId: linuxServer.id, params: {} },
    });
    assert.equal(linuxPowerCancelRequest.status, 201);
    const linuxPowerCancelled = await approveSingleAndDrain(linuxPowerCancelRequest.json.operation.id);
    assert.equal(linuxPowerCancelled.status, "succeeded");
    assert.equal(JSON.parse(linuxPowerCancelled.result).observed, "idle");
    assert.ok(connector.calls.some((call) => call[0] === "cancelLinuxPower"));
    const linuxMissingPowerCancel = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.power.cancel", serverId: linuxServer.id, params: {} },
    });
    assert.equal(linuxMissingPowerCancel.status, 400);
    assert.match(linuxMissingPowerCancel.json.error, /No hay ninguna acción de energía programada/);
    connector.failNextLinuxPowerSchedule(true);
    const linuxFailingPowerRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.power.schedule", serverId: linuxServer.id, params: { action: "shutdown", delaySeconds: 120 } },
    });
    assert.equal(linuxFailingPowerRequest.status, 201);
    const linuxFailedPower = await approveCriticalAndDrain(linuxFailingPowerRequest.json.operation.id);
    assert.equal(linuxFailedPower.status, "failed");
    assert.equal(JSON.parse(linuxFailedPower.result).rollback, "succeeded");

    const selinuxModeRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.selinux.mode.set", serverId: linuxServer.id, params: { mode: "permissive" } },
    });
    assert.equal(selinuxModeRequest.status, 201);
    assert.equal(JSON.parse(selinuxModeRequest.json.operation.planJson).requiredApprovals, 2);
    const selinuxModeApplied = await approveCriticalAndDrain(selinuxModeRequest.json.operation.id);
    assert.equal(selinuxModeApplied.status, "succeeded");
    assert.equal(JSON.parse(selinuxModeApplied.result).selinuxMode, "permissive");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxSelinuxMode" && call[1] === "permissive"));
    const duplicateSelinuxMode = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.selinux.mode.set", serverId: linuxServer.id, params: { mode: "permissive" } },
    });
    assert.equal(duplicateSelinuxMode.status, 400);
    assert.match(duplicateSelinuxMode.json.error, /ya está en modo permissive/);
    const selinuxBooleanRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.selinux.boolean.set", serverId: linuxServer.id, params: { boolean: "httpd_can_network_connect", enabled: true } },
    });
    assert.equal(selinuxBooleanRequest.status, 201);
    const selinuxBooleanApplied = await approveCriticalAndDrain(selinuxBooleanRequest.json.operation.id);
    assert.equal(selinuxBooleanApplied.status, "succeeded");
    const selinuxBooleanResult = JSON.parse(selinuxBooleanApplied.result);
    assert.equal(selinuxBooleanResult.selinuxBoolean, "httpd_can_network_connect");
    assert.equal(selinuxBooleanResult.selinuxBooleanValue, "on");
    const duplicateBoolean = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.selinux.boolean.set", serverId: linuxServer.id, params: { boolean: "httpd_can_network_connect", enabled: true } },
    });
    assert.equal(duplicateBoolean.status, 400);
    assert.match(duplicateBoolean.json.error, /ya está en on/);
    const apparmorRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.apparmor.profile.set_mode", serverId: linuxServer.id, params: { profile: "docker-default", mode: "complain" } },
    });
    assert.equal(apparmorRequest.status, 201);
    const apparmorApplied = await approveCriticalAndDrain(apparmorRequest.json.operation.id);
    assert.equal(apparmorApplied.status, "succeeded");
    const apparmorResult = JSON.parse(apparmorApplied.result);
    assert.equal(apparmorResult.apparmorProfile, "docker-default");
    assert.equal(apparmorResult.apparmorMode, "complain");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxApparmorProfileMode" && call[1] === "docker-default" && call[2] === "complain"));
    const missingProfile = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.apparmor.profile.set_mode", serverId: linuxServer.id, params: { profile: "no-existe", mode: "enforce" } },
    });
    assert.equal(missingProfile.status, 400);
    assert.match(missingProfile.json.error, /no existe en el servidor/);
    connector.setLinuxSecurityState({ apparmorManageable: false });
    const missingTooling = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.apparmor.profile.set_mode", serverId: linuxServer.id, params: { profile: "docker-default", mode: "enforce" } },
    });
    assert.equal(missingTooling.status, 400);
    assert.match(missingTooling.json.error, /aa-enforce\/aa-complain/);
    connector.setLinuxSecurityState({ selinuxAvailable: false });
    const selinuxUnavailable = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.selinux.mode.set", serverId: linuxServer.id, params: { mode: "enforcing" } },
    });
    assert.equal(selinuxUnavailable.status, 400);
    assert.match(selinuxUnavailable.json.error, /SELinux no está habilitado/);

    const aclRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.file.acl.set", serverId: linuxServer.id, params: { path: "/var/www/html/demo.txt", entries: [{ type: "user", name: "www-data", permissions: "rw-" }] } },
    });
    assert.equal(aclRequest.status, 201);
    assert.equal(JSON.parse(aclRequest.json.operation.planJson).requiredApprovals, 2);
    const aclApplied = await approveCriticalAndDrain(aclRequest.json.operation.id);
    assert.equal(aclApplied.status, "succeeded");
    const aclResult = JSON.parse(aclApplied.result);
    assert.equal(aclResult.fileAclState, "applied");
    assert.equal(aclResult.fileAclPath, "/var/www/html/demo.txt");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxFileAcl" && call[1] === "/var/www/html/demo.txt" && call[2] === 1));
    const duplicateAcl = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.file.acl.set", serverId: linuxServer.id, params: { path: "/var/www/html/demo.txt", entries: [{ type: "user", name: "www-data", permissions: "rw-" }] } },
    });
    assert.equal(duplicateAcl.status, 400);
    assert.match(duplicateAcl.json.error, /ya contiene las entradas/);
    const outsideRoot = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.file.acl.set", serverId: linuxServer.id, params: { path: "/etc/passwd", entries: [{ type: "user", name: "www-data", permissions: "r--" }] } },
    });
    assert.equal(outsideRoot.status, 400);
    assert.match(outsideRoot.json.error, /raíces permitidas/);
    const aclRemoveRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.file.acl.remove", serverId: linuxServer.id, params: { path: "/var/www/html/demo.txt", entries: [{ type: "user", name: "www-data" }] } },
    });
    assert.equal(aclRemoveRequest.status, 201);
    const aclRemoved = await approveCriticalAndDrain(aclRemoveRequest.json.operation.id);
    assert.equal(aclRemoved.status, "succeeded");
    assert.equal(JSON.parse(aclRemoved.result).fileAclState, "absent");
    assert.ok(connector.calls.some((call) => call[0] === "removeLinuxFileAcl" && call[1] === "/var/www/html/demo.txt" && call[2] === 1));
    const missingAclRemove = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.file.acl.remove", serverId: linuxServer.id, params: { path: "/var/www/html/demo.txt", entries: [{ type: "user", name: "www-data" }] } },
    });
    assert.equal(missingAclRemove.status, 400);
    assert.match(missingAclRemove.json.error, /no existen en la ruta/);

    const quotaRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.quota.set", serverId: linuxServer.id, params: { filesystem: "/", targetType: "user", name: "operador_demo", softKb: 1024, hardKb: 2048 } },
    });
    assert.equal(quotaRequest.status, 201);
    assert.equal(JSON.parse(quotaRequest.json.operation.planJson).requiredApprovals, 2);
    const quotaApplied = await approveCriticalAndDrain(quotaRequest.json.operation.id);
    assert.equal(quotaApplied.status, "succeeded");
    assert.equal(JSON.parse(quotaApplied.result).quotaState, "configured");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxQuota" && call[1] === "user" && call[2] === "operador_demo" && call[3] === "/" && call[4] === 1024 && call[5] === 2048));
    const duplicateQuota = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.quota.set", serverId: linuxServer.id, params: { filesystem: "/", targetType: "user", name: "operador_demo", softKb: 1024, hardKb: 2048 } },
    });
    assert.equal(duplicateQuota.status, 400);
    assert.match(duplicateQuota.json.error, /ya tiene los límites/);
    const invalidQuota = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.quota.set", serverId: linuxServer.id, params: { filesystem: "/", targetType: "user", name: "operador_demo", softKb: 3000, hardKb: 2000 } },
    });
    assert.equal(invalidQuota.status, 400);

    const nfsRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.nfs.export.set", serverId: linuxServer.id, params: { name: "datos", enabled: true, path: "/srv/datos", clients: "192.168.243.0/24", options: ["rw", "sync", "no_subtree_check"] } },
    });
    assert.equal(nfsRequest.status, 201);
    assert.equal(JSON.parse(nfsRequest.json.operation.planJson).requiredApprovals, 2);
    const nfsApplied = await approveCriticalAndDrain(nfsRequest.json.operation.id);
    assert.equal(nfsApplied.status, "succeeded");
    assert.equal(JSON.parse(nfsApplied.result).nfsExportState, "present");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxNfsExport" && call[1] === "datos" && call[2] === "/srv/datos 192.168.243.0/24(rw,sync,no_subtree_check)"));
    const nfsDisableRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.nfs.export.set", serverId: linuxServer.id, params: { name: "datos", enabled: false } },
    });
    assert.equal(nfsDisableRequest.status, 201);
    const nfsDisabled = await approveCriticalAndDrain(nfsDisableRequest.json.operation.id);
    assert.equal(nfsDisabled.status, "succeeded");
    assert.equal(JSON.parse(nfsDisabled.result).nfsExportState, "absent");
    const nfsMissing = await request("/api/operations/preview", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.nfs.export.set", serverId: linuxServer.id, params: { name: "datos", enabled: false } },
    });
    assert.equal(nfsMissing.status, 400);
    assert.match(nfsMissing.json.error, /no existe/);

    const sambaRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.samba.share.set", serverId: linuxServer.id, params: { name: "docs", enabled: true, path: "/var/www/html", readOnly: true } },
    });
    assert.equal(sambaRequest.status, 201);
    const sambaApplied = await approveCriticalAndDrain(sambaRequest.json.operation.id);
    assert.equal(sambaApplied.status, "succeeded");
    assert.equal(JSON.parse(sambaApplied.result).sambaShareState, "present");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxSambaShare" && call[1] === "docs" && call[2] === "/var/www/html" && call[3] === true && call[4] === true));
    const sambaDisableRequest = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "linux.samba.share.set", serverId: linuxServer.id, params: { name: "docs", enabled: false } },
    });
    assert.equal(sambaDisableRequest.status, 201);
    const sambaDisabled = await approveCriticalAndDrain(sambaDisableRequest.json.operation.id);
    assert.equal(sambaDisabled.status, "succeeded");
    assert.equal(JSON.parse(sambaDisabled.result).sambaShareState, "absent");

    const lvRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.lvm.lv.create", serverId: linuxServer.id, params: { vgName: "vg_demo", lvName: "lv_demo", sizeMb: 512 } } });
    assert.equal(lvRequest.status, 201);
    const lvCreated = await approveCriticalAndDrain(lvRequest.json.operation.id);
    assert.equal(lvCreated.status, "succeeded");
    assert.equal(JSON.parse(lvCreated.result).lvmLvState, "present");
    assert.ok(connector.calls.some((call) => call[0] === "createLinuxLvmLv" && call[1] === "vg_demo" && call[2] === "lv_demo" && call[3] === 512));
    const duplicateLv = await request("/api/operations/preview", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.lvm.lv.create", serverId: linuxServer.id, params: { vgName: "vg_demo", lvName: "lv_demo", sizeMb: 512 } } });
    assert.equal(duplicateLv.status, 400);

    const snapshotRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.lvm.snapshot.create", serverId: linuxServer.id, params: { vgName: "vg_demo", lvName: "lv_demo", snapshotName: "snap_demo", sizeMb: 128 } } });
    assert.equal(snapshotRequest.status, 201);
    const snapshotCreated = await approveCriticalAndDrain(snapshotRequest.json.operation.id);
    assert.equal(snapshotCreated.status, "succeeded");
    assert.equal(JSON.parse(snapshotCreated.result).lvmSnapshotState, "present");
    const snapshotRemoveRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.lvm.snapshot.remove", serverId: linuxServer.id, params: { vgName: "vg_demo", snapshotName: "snap_demo" } } });
    assert.equal(snapshotRemoveRequest.status, 201);
    const snapshotRemoved = await approveCriticalAndDrain(snapshotRemoveRequest.json.operation.id);
    assert.equal(snapshotRemoved.status, "succeeded");
    const lvRemoveRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.lvm.lv.remove", serverId: linuxServer.id, params: { vgName: "vg_demo", lvName: "lv_demo" } } });
    assert.equal(lvRemoveRequest.status, 201);
    const lvRemoved = await approveCriticalAndDrain(lvRemoveRequest.json.operation.id);
    assert.equal(lvRemoved.status, "succeeded");

    const fstabRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.fstab.entry.set", serverId: linuxServer.id, params: { name: "datos", enabled: true, device: "/dev/sdb1", mountpoint: "/srv/datos", fstype: "ext4", options: "defaults,noatime" } } });
    assert.equal(fstabRequest.status, 201);
    const fstabApplied = await approveCriticalAndDrain(fstabRequest.json.operation.id);
    assert.equal(fstabApplied.status, "succeeded");
    assert.equal(JSON.parse(fstabApplied.result).fstabState, "present");
    const fstabDisable = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.fstab.entry.set", serverId: linuxServer.id, params: { name: "datos", enabled: false } } });
    assert.equal(fstabDisable.status, 201);
    const fstabRemoved = await approveCriticalAndDrain(fstabDisable.json.operation.id);
    assert.equal(fstabRemoved.status, "succeeded");
    assert.equal(JSON.parse(fstabRemoved.result).fstabState, "absent");

    const mkfsRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.fs.mkfs", serverId: linuxServer.id, params: { device: "/dev/sdb1", fstype: "xfs", label: "datos" } } });
    assert.equal(mkfsRequest.status, 201);
    const mkfsApplied = await approveCriticalAndDrain(mkfsRequest.json.operation.id);
    assert.equal(mkfsApplied.status, "succeeded");
    assert.equal(JSON.parse(mkfsApplied.result).filesystemType, "xfs");
    assert.ok(connector.calls.some((call) => call[0] === "runLinuxMkfs" && call[1] === "/dev/sdb1" && call[2] === "xfs"));

    const expandRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.fs.expand", serverId: linuxServer.id, params: { mountpoint: "/srv/demo" } } });
    assert.equal(expandRequest.status, 201);
    const expanded = await approveCriticalAndDrain(expandRequest.json.operation.id);
    assert.equal(expanded.status, "succeeded");
    assert.equal(JSON.parse(expanded.result).filesystemState, "expanded");
    assert.ok(connector.calls.some((call) => call[0] === "expandLinuxFilesystem" && call[1] === "/srv/demo"));

    const dnsRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.network.dns.set", serverId: linuxServer.id, params: { servers: ["1.1.1.1", "8.8.8.8"] } } });
    assert.equal(dnsRequest.status, 201);
    assert.equal(JSON.parse(dnsRequest.json.operation.planJson).requiredApprovals, 2);
    const dnsApplied = await approveCriticalAndDrain(dnsRequest.json.operation.id);
    assert.equal(dnsApplied.status, "succeeded");
    assert.equal(JSON.parse(dnsApplied.result).dnsState, "configured");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxNetworkDns" && typeof call[1] === "string" && call[1].includes("DNS=1.1.1.1 8.8.8.8")));
    const duplicateDns = await request("/api/operations/preview", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.network.dns.set", serverId: linuxServer.id, params: { servers: ["1.1.1.1", "8.8.8.8"] } } });
    assert.equal(duplicateDns.status, 400);
    assert.match(duplicateDns.json.error, /ya coincide/);
    const invalidDns = await request("/api/operations/preview", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.network.dns.set", serverId: linuxServer.id, params: { servers: ["no-es-ip"] } } });
    assert.equal(invalidDns.status, 400);
    const dnsClearRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.network.dns.set", serverId: linuxServer.id, params: { servers: [] } } });
    assert.equal(dnsClearRequest.status, 201);
    const dnsCleared = await approveCriticalAndDrain(dnsClearRequest.json.operation.id);
    assert.equal(dnsCleared.status, "succeeded");
    assert.equal(JSON.parse(dnsCleared.result).dnsState, "default");

    const routeRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.network.route.set", serverId: linuxServer.id, params: { destination: "10.20.0.0/16", enabled: true, gateway: "192.168.243.1", device: "eth0" } } });
    assert.equal(routeRequest.status, 201);
    const routeApplied = await approveCriticalAndDrain(routeRequest.json.operation.id);
    assert.equal(routeApplied.status, "succeeded");
    assert.equal(JSON.parse(routeApplied.result).routeState, "present");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxNetworkRoute" && call[1] === "10.20.0.0/16" && call[2] === "192.168.243.1" && call[3] === "eth0"));
    const defaultRoute = await request("/api/operations/preview", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.network.route.set", serverId: linuxServer.id, params: { destination: "0.0.0.0/0", enabled: true, gateway: "192.168.243.1" } } });
    assert.equal(defaultRoute.status, 400);
    const routeRemoveRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.network.route.set", serverId: linuxServer.id, params: { destination: "10.20.0.0/16", enabled: false } } });
    assert.equal(routeRemoveRequest.status, 201);
    const routeRemoved = await approveCriticalAndDrain(routeRemoveRequest.json.operation.id);
    assert.equal(routeRemoved.status, "succeeded");
    assert.equal(JSON.parse(routeRemoved.result).routeState, "absent");

    const netplanYaml = "network:\n  version: 2\n  vlans:\n    vlan100:\n      id: 100\n      link: ens33\n      dhcp4: true\n";
    const netplanRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.network.netplan.apply", serverId: linuxServer.id, params: { name: "vlan100", yaml: netplanYaml, delaySeconds: 120 } } });
    assert.equal(netplanRequest.status, 201);
    const netplanApplied = await approveCriticalAndDrain(netplanRequest.json.operation.id);
    assert.equal(netplanApplied.status, "succeeded");
    const netplanResult = JSON.parse(netplanApplied.result);
    assert.equal(netplanResult.netplanState, "pending");
    assert.equal(netplanResult.netplanConfirmWithinSeconds, 120);
    assert.ok(connector.calls.some((call) => call[0] === "applyLinuxNetplan" && call[1] === "vlan100" && call[2] === 120));
    const duplicateNetplan = await request("/api/operations/preview", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.network.netplan.apply", serverId: linuxServer.id, params: { name: "vlan100", yaml: netplanYaml } } });
    assert.equal(duplicateNetplan.status, 400);
    assert.match(duplicateNetplan.json.error, /ya existe un cambio netplan pendiente/i);
    const netplanConfirm = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.network.netplan.confirm", serverId: linuxServer.id, params: { name: "vlan100" } } });
    assert.equal(netplanConfirm.status, 201);
    const netplanConfirmed = await approveCriticalAndDrain(netplanConfirm.json.operation.id);
    assert.equal(netplanConfirmed.status, "succeeded");
    assert.equal(JSON.parse(netplanConfirmed.result).netplanState, "confirmed");
    const missingConfirm = await request("/api/operations/preview", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.network.netplan.confirm", serverId: linuxServer.id, params: { name: "vlan100" } } });
    assert.equal(missingConfirm.status, 400);
    assert.match(missingConfirm.json.error, /No hay un cambio netplan pendiente/);

    const maskRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.systemd.unit.set_masked", serverId: linuxServer.id, params: { unitName: "nginx.service", masked: true } } });
    assert.equal(maskRequest.status, 201);
    const masked = await approveCriticalAndDrain(maskRequest.json.operation.id);
    assert.equal(masked.status, "succeeded");
    assert.equal(JSON.parse(masked.result).systemdMasked, true);
    assert.ok(connector.calls.some((call) => call[0] === "setSystemdUnitMasked" && call[1] === "nginx.service" && call[2] === true));
    const kernelRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.kernel.module.set", serverId: linuxServer.id, params: { module: "dummy", loaded: true } } });
    assert.equal(kernelRequest.status, 201);
    const kernelLoaded = await approveCriticalAndDrain(kernelRequest.json.operation.id);
    assert.equal(kernelLoaded.status, "succeeded");
    assert.equal(JSON.parse(kernelLoaded.result).kernelModuleLoaded, true);
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxKernelModuleState" && call[1] === "dummy" && call[2] === true));

    const cronRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.cron.job.set", serverId: linuxServer.id, params: { name: "demo", enabled: true, schedule: "0 3 * * *", user: "cparra", command: "/usr/bin/true" } } });
    assert.equal(cronRequest.status, 201);
    const cronApplied = await approveCriticalAndDrain(cronRequest.json.operation.id);
    assert.equal(cronApplied.status, "succeeded");
    assert.equal(JSON.parse(cronApplied.result).cronJobState, "present");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxCronJob" && call[1] === "demo" && call[2] === "0 3 * * *" && call[3] === "cparra" && call[4] === "/usr/bin/true"));
    const cronRemove = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.cron.job.set", serverId: linuxServer.id, params: { name: "demo", enabled: false } } });
    assert.equal(cronRemove.status, 201);
    const cronRemoved = await approveCriticalAndDrain(cronRemove.json.operation.id);
    assert.equal(cronRemoved.status, "succeeded");
    assert.equal(JSON.parse(cronRemoved.result).cronJobState, "absent");

    const retentionRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.logs.journald.retention.set", serverId: linuxServer.id, params: { maxUse: "200M" } } });
    assert.equal(retentionRequest.status, 201);
    const retentionApplied = await approveSingleAndDrain(retentionRequest.json.operation.id);
    assert.equal(retentionApplied.status, "succeeded");
    assert.equal(JSON.parse(retentionApplied.result).journaldRetentionState, "configured");
    assert.ok(connector.calls.some((call) => call[0] === "setLinuxJournaldRetention" && typeof call[1] === "string" && call[1].includes("SystemMaxUse=200M")));
    const duplicateRetention = await request("/api/operations/preview", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.logs.journald.retention.set", serverId: linuxServer.id, params: { maxUse: "200M" } } });
    assert.equal(duplicateRetention.status, 400);
    const resetRetention = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.logs.journald.retention.set", serverId: linuxServer.id, params: { maxUse: null } } });
    assert.equal(resetRetention.status, 201);
    const retentionReset = await approveSingleAndDrain(resetRetention.json.operation.id);
    assert.equal(retentionReset.status, "succeeded");
    assert.equal(JSON.parse(retentionReset.result).journaldRetentionState, "default");

    const backupRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.backup.create", serverId: linuxServer.id, params: { name: "configs_demo", profile: "configs" } } });
    assert.equal(backupRequest.status, 201);
    const backupCreated = await approveSingleAndDrain(backupRequest.json.operation.id);
    assert.equal(backupCreated.status, "succeeded");
    assert.equal(JSON.parse(backupCreated.result).backupState, "present");
    assert.ok(connector.calls.some((call) => call[0] === "createLinuxBackup" && call[1] === "configs_demo" && call[2] === "configs"));
    const duplicateBackup = await request("/api/operations/preview", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.backup.create", serverId: linuxServer.id, params: { name: "configs_demo", profile: "configs" } } });
    assert.equal(duplicateBackup.status, 400);
    assert.match(duplicateBackup.json.error, /Ya existe un backup/);
    const backupVerify = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.backup.verify", serverId: linuxServer.id, params: { name: "configs_demo" } } });
    assert.equal(backupVerify.status, 201);
    const backupVerified = await approveSingleAndDrain(backupVerify.json.operation.id);
    assert.equal(backupVerified.status, "succeeded");
    assert.equal(JSON.parse(backupVerified.result).restoreVerified, true);
    assert.ok(connector.calls.some((call) => call[0] === "verifyLinuxBackup" && call[1] === "configs_demo"));
    const backupRestore = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.backup.restore", serverId: linuxServer.id, params: { name: "configs_demo" } } });
    assert.equal(backupRestore.status, 201);
    assert.equal(JSON.parse(backupRestore.json.operation.planJson).requiredApprovals, 2);
    const backupRestored = await approveCriticalAndDrain(backupRestore.json.operation.id);
    assert.equal(backupRestored.status, "succeeded");
    assert.equal(JSON.parse(backupRestored.result).restored, true);
    assert.ok(connector.calls.some((call) => call[0] === "restoreLinuxBackup" && call[1] === "configs_demo"));
    const backupRemove = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.backup.remove", serverId: linuxServer.id, params: { name: "configs_demo" } } });
    assert.equal(backupRemove.status, 201);
    const backupRemoved = await approveSingleAndDrain(backupRemove.json.operation.id);
    assert.equal(backupRemoved.status, "succeeded");
    assert.equal(JSON.parse(backupRemoved.result).backupState, "absent");

    const appReload = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.app_service.reload", serverId: linuxServer.id, params: { service: "postgresql" } } });
    assert.equal(appReload.status, 201);
    const appReloaded = await approveSingleAndDrain(appReload.json.operation.id);
    assert.equal(appReloaded.status, "succeeded");
    assert.equal(JSON.parse(appReloaded.result).appServiceActive, true);
    assert.ok(connector.calls.some((call) => call[0] === "reloadLinuxAppService" && call[1] === "postgresql" && call[2] === "reload"));
    const missingApp = await request("/api/operations/preview", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.app_service.reload", serverId: linuxServer.id, params: { service: "php-fpm" } } });
    assert.equal(missingApp.status, 400);
    assert.match(missingApp.json.error, /no está instalado/);

    const testCert = "-----BEGIN CERTIFICATE-----\nMIIBdemo\n-----END CERTIFICATE-----\n";
    const testKey = "-----BEGIN PRIVATE KEY-----\nMIIEdemo\n-----END PRIVATE KEY-----\n";
    const tlsRequest = await request("/api/operations", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.tls.certificate.set", serverId: linuxServer.id, params: { name: "web_demo", certificate: testCert, privateKey: testKey } } });
    assert.equal(tlsRequest.status, 201);
    assert.equal(JSON.parse(tlsRequest.json.operation.planJson).requiredApprovals, 2);
    assert.equal(tlsRequest.json.operation.paramsJson.includes("MIIEdemo"), false);
    const tlsApplied = await approveCriticalAndDrain(tlsRequest.json.operation.id);
    assert.equal(tlsApplied.status, "succeeded");
    const tlsResult = JSON.parse(tlsApplied.result);
    assert.equal(tlsResult.tlsCertificateState, "present");
    assert.equal(tlsResult.tlsCertificatePath, "/etc/ssl/infraops/web_demo.crt");
    assert.ok(connector.calls.some((call) => call[0] === "deployLinuxTlsCertificate" && call[1] === "web_demo"));
    const duplicateTls = await request("/api/operations/preview", { method: "POST", cookie: admin1Cookie, body: { operationId: "linux.tls.certificate.set", serverId: linuxServer.id, params: { name: "web_demo", certificate: testCert, privateKey: testKey } } });
    assert.equal(duplicateTls.status, 400);
    assert.match(duplicateTls.json.error, /ya está desplegado/);
  } finally {
    server.close();
    await once(server, "close");
  }
});

test("WinRM: operaciones de firewall y tarea programada normalizan respuestas y validan nombres", async () => {
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "firewallRuleState") return { name: "Regla", enabled: "True", profile: "Any", direction: "Inbound", action: "Allow" };
    if (mode === "setFirewallRule") return { name: "Regla", enabled: "False" };
    if (mode === "scheduledTaskState") return { taskName: "Tarea", taskPath: "\\", state: "Disabled", enabled: false };
    if (mode === "setScheduledTask") return { taskName: "Tarea", taskPath: "\\", state: "Ready", enabled: true };
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const firewall = await connector.getFirewallRuleState(serverRecord, credentials, "Regla");
  assert.equal(firewall.enabled, true);
  assert.equal(firewall.action, "Allow");
  const changed = await connector.setFirewallRuleEnabled(serverRecord, credentials, "Regla", false);
  assert.equal(changed.enabled, false);
  const task = await connector.getScheduledTaskState(serverRecord, credentials, "Tarea", "\\");
  assert.equal(task.enabled, false);
  const enabledTask = await connector.setScheduledTaskEnabled(serverRecord, credentials, "Tarea", "\\", true);
  assert.equal(enabledTask.enabled, true);
  assert.deepEqual(modes.map((entry) => entry.mode), ["firewallRuleState", "setFirewallRule", "scheduledTaskState", "setScheduledTask"]);
  await assert.rejects(() => connector.getFirewallRuleState(serverRecord, credentials, "Regla*"), /no es válido/);
  await assert.rejects(() => connector.getScheduledTaskState(serverRecord, credentials, "Tarea", "no-absoluta"), /no es válida/);
});

test("WinRM: operaciones de servicio normalizan estado y bloquean servicios críticos", async () => {
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "windowsServiceState") return { serviceName: "Spooler", status: "Running", startMode: "Auto" };
    if (mode === "setWindowsServiceControl") return { serviceName: "Spooler", status: extra.action === "stop" ? "Stopped" : "Running", startMode: "Auto" };
    if (mode === "setWindowsServiceStartupType") return { serviceName: "Spooler", status: "Running", startMode: "Manual" };
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const initial = await connector.getWindowsServiceState(serverRecord, credentials, "Spooler");
  assert.deepEqual(initial, { serviceName: "Spooler", status: "running", startMode: "automatic" });
  const stopped = await connector.setWindowsServiceState(serverRecord, credentials, "Spooler", "stop");
  assert.equal(stopped.status, "stopped");
  const manual = await connector.setWindowsServiceStartupType(serverRecord, credentials, "Spooler", "manual");
  assert.equal(manual.startMode, "manual");
  assert.deepEqual(modes.map((entry) => entry.mode), ["windowsServiceState", "setWindowsServiceControl", "setWindowsServiceStartupType"]);
  await assert.rejects(() => connector.getWindowsServiceState(serverRecord, credentials, "lsass"), /no es válido/);
  await assert.rejects(() => connector.setWindowsServiceState(serverRecord, credentials, "Spooler*", "stop"), /no es válido/);
  await assert.rejects(() => connector.setWindowsServiceStartupType(serverRecord, credentials, "Spooler", "invalid"), /no es válido/);
});

test("WinRM: creación de reglas de firewall y membresía de grupos locales usan SID y validan parámetros", async () => {
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "firewallRuleExists") return { exists: false, count: 0 };
    if (mode === "createFirewallRule") return { name: extra.ruleName, enabled: true, profile: "Any", direction: "Inbound", action: "Allow" };
    if (mode === "deleteFirewallRule") return true;
    if (mode === "localGroupMemberState") return { groupSid: extra.groupSid, member: extra.member, present: false };
    if (mode === "setLocalGroupMember") return { groupSid: extra.groupSid, member: extra.member, present: extra.present };
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const exists = await connector.firewallRuleExists(serverRecord, credentials, "Abrir HTTPS");
  assert.deepEqual(exists, { exists: false, count: 0 });
  const created = await connector.createFirewallRule(serverRecord, credentials, {
    ruleName: "Abrir HTTPS", direction: "inbound", action: "allow", protocol: "tcp", localPort: "443", profile: "any",
  });
  assert.equal(created.name, "Abrir HTTPS");
  assert.equal(created.enabled, true);
  await connector.deleteFirewallRule(serverRecord, credentials, "Abrir HTTPS");
  const before = await connector.getLocalGroupMemberState(serverRecord, credentials, "S-1-5-32-555", "operador");
  assert.equal(before.present, false);
  const added = await connector.setLocalGroupMember(serverRecord, credentials, "S-1-5-32-555", "operador", true);
  assert.equal(added.present, true);
  assert.deepEqual(modes.map((entry) => entry.mode), ["firewallRuleExists", "createFirewallRule", "deleteFirewallRule", "localGroupMemberState", "setLocalGroupMember"]);
  assert.equal(modes[1].extra.localPort, "443");
  await assert.rejects(() => connector.getLocalGroupMemberState(serverRecord, credentials, "S-1-5-32-544", "operador"), /no permitido/);
  await assert.rejects(() => connector.setLocalGroupMember(serverRecord, credentials, "S-1-5-32-555", "operador*", true), /no es válido/);
  await assert.rejects(() => connector.createFirewallRule(serverRecord, credentials, {
    ruleName: "Mala", direction: "inbound", action: "allow", protocol: "tcp", localPort: "70000", profile: "any",
  }), /no es válido/);
});

test("WinRM: usuario local y RDP normalizan estado y validan entradas", async () => {
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "localUserState") return { userName: "operador", enabled: "True" };
    if (mode === "setLocalUserEnabled") return { userName: "operador", enabled: extra.enabled };
    if (mode === "rdpState") return { enabled: 1 };
    if (mode === "setRdpEnabled") return { enabled: extra.enabled };
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const userState = await connector.getLocalUserEnabledState(serverRecord, credentials, "operador");
  assert.deepEqual(userState, { userName: "operador", enabled: true });
  const disabled = await connector.setLocalUserEnabled(serverRecord, credentials, "operador", false);
  assert.equal(disabled.enabled, false);
  const rdpState = await connector.getRdpEnabledState(serverRecord, credentials);
  assert.equal(rdpState.enabled, true);
  const rdpDisabled = await connector.setRdpEnabled(serverRecord, credentials, false);
  assert.equal(rdpDisabled.enabled, false);
  assert.deepEqual(modes.map((entry) => entry.mode), ["localUserState", "setLocalUserEnabled", "rdpState", "setRdpEnabled"]);
  await assert.rejects(() => connector.getLocalUserEnabledState(serverRecord, credentials, "Administrator"), /no es válido/);
  await assert.rejects(() => connector.setLocalUserEnabled(serverRecord, credentials, "operador*", false), /no es válido/);
});

test("WinRM: usuarios locales normalizan estado, inventario y validan contraseña y descripción", async () => {
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "windowsLocalUserState") {
      if (extra.userName === "ausente") return { userName: extra.userName, exists: false, enabled: null, description: null };
      return { userName: extra.userName, exists: true, enabled: "True", description: "Operador local" };
    }
    if (mode === "createWindowsLocalUser" || mode === "setWindowsLocalUserPassword" || mode === "setWindowsLocalUserDescription") {
      return { userName: extra.userName, exists: true, enabled: true, description: extra.description ?? "Operador local" };
    }
    if (mode === "removeWindowsLocalUser") return { userName: extra.userName, exists: false, enabled: null, description: null };
    if (mode === "windowsLocalUsers") {
      return {
        supported: true,
        users: [{ name: "operador", sid: "S-1-5-21-1000", enabled: true, description: "Operador local", lastLogon: "2026-12-27T09:00:00.000Z", passwordExpires: null }],
        groups: [{ name: "Administradores", sid: "S-1-5-32-544", description: "Grupo de administradores", members: ["SERVER\\Administrator"] }],
      };
    }
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const missing = await connector.getWindowsLocalUserState(serverRecord, credentials, "ausente");
  assert.deepEqual(missing, { userName: "ausente", exists: false, enabled: null, description: null });
  const existing = await connector.getWindowsLocalUserState(serverRecord, credentials, "operador");
  assert.deepEqual(existing, { userName: "operador", exists: true, enabled: true, description: "Operador local" });
  const created = await connector.createWindowsLocalUser(serverRecord, credentials, { userName: "nuevo.usuario", password: "ClaveSegura-1234!", description: "Respaldo" });
  assert.equal(created.exists, true);
  assert.equal(created.description, "Respaldo");
  const passwordChanged = await connector.setWindowsLocalUserPassword(serverRecord, credentials, "operador", "OtraClave-1234!");
  assert.equal(passwordChanged.exists, true);
  const described = await connector.setWindowsLocalUserDescription(serverRecord, credentials, "operador", "Nueva descripción");
  assert.equal(described.description, "Nueva descripción");
  const removed = await connector.removeWindowsLocalUser(serverRecord, credentials, "nuevo.usuario");
  assert.equal(removed.exists, false);
  const inventory = await connector.getWindowsLocalUsers(serverRecord, credentials);
  assert.equal(inventory.supported, true);
  assert.deepEqual(inventory.users, [{ name: "operador", sid: "S-1-5-21-1000", enabled: true, description: "Operador local", lastLogon: "2026-12-27T09:00:00.000Z", passwordExpires: null }]);
  assert.deepEqual(inventory.groups, [{ name: "Administradores", sid: "S-1-5-32-544", description: "Grupo de administradores", members: ["SERVER\\Administrator"] }]);
  assert.deepEqual(modes.map((entry) => entry.mode), ["windowsLocalUserState", "windowsLocalUserState", "createWindowsLocalUser", "setWindowsLocalUserPassword", "setWindowsLocalUserDescription", "removeWindowsLocalUser", "windowsLocalUsers"]);
  await assert.rejects(() => connector.getWindowsLocalUserState(serverRecord, credentials, "Administrator"), /no es válido/);
  await assert.rejects(() => connector.createWindowsLocalUser(serverRecord, credentials, { userName: "nuevo.usuario", password: "corta", description: null }), /12 y 128/);
  await assert.rejects(() => connector.createWindowsLocalUser(serverRecord, credentials, { userName: "nuevo.usuario", password: "ClaveSegura-1234!", description: "x".repeat(49) }), /descripción/);
  await assert.rejects(() => connector.setWindowsLocalUserDescription(serverRecord, credentials, "operador", "linea\nnueva"), /descripción/);
});

test("WinRM: sitios y pools IIS normalizan estado y validan nombres", async () => {
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "iisSiteState") return { siteName: extra.siteName, state: "Started" };
    if (mode === "setIisSiteState") return { siteName: extra.siteName, state: extra.state };
    if (mode === "iisAppPoolState") return { appPoolName: extra.appPoolName, state: "Stopped" };
    if (mode === "setIisAppPoolState") return { appPoolName: extra.appPoolName, state: extra.state };
    if (mode === "recycleIisAppPool") return { appPoolName: extra.appPoolName, state: "Started" };
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const site = await connector.getIisSiteState(serverRecord, credentials, "Default Web Site");
  assert.deepEqual(site, { siteName: "Default Web Site", state: "started" });
  const stoppedSite = await connector.setIisSiteState(serverRecord, credentials, "Default Web Site", "stopped");
  assert.equal(stoppedSite.state, "stopped");
  const pool = await connector.getIisAppPoolState(serverRecord, credentials, "DefaultAppPool");
  assert.deepEqual(pool, { appPoolName: "DefaultAppPool", state: "stopped" });
  const startedPool = await connector.setIisAppPoolState(serverRecord, credentials, "DefaultAppPool", "started");
  assert.equal(startedPool.state, "started");
  const recycledPool = await connector.recycleIisAppPool(serverRecord, credentials, "DefaultAppPool");
  assert.equal(recycledPool.state, "started");
  assert.deepEqual(modes.map((entry) => entry.mode), ["iisSiteState", "setIisSiteState", "iisAppPoolState", "setIisAppPoolState", "recycleIisAppPool"]);
  await assert.rejects(() => connector.getIisSiteState(serverRecord, credentials, "Default Web Site*"), /no es válido/);
  await assert.rejects(() => connector.setIisAppPoolState(serverRecord, credentials, "DefaultAppPool", "recycled"), /no es válido/);
  await assert.rejects(() => connector.recycleIisAppPool(serverRecord, credentials, "DefaultAppPool\\x"), /no es válido/);
});

test("WinRM: bindings IIS y modo de inicio de AppPool normalizan estado y validan entradas", async () => {
  const modes = [];
  const thumbprint = "C".repeat(40);
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "iisBindingState") {
      return {
        siteName: extra.siteName,
        protocol: extra.protocol,
        port: extra.port,
        hostHeader: extra.hostHeader,
        exists: extra.port === 8080,
        certificateThumbprint: extra.port === 8080 ? null : thumbprint,
      };
    }
    if (mode === "addIisBinding") {
      return {
        siteName: extra.siteName,
        protocol: extra.protocol,
        port: extra.port,
        hostHeader: extra.hostHeader,
        exists: "True",
        certificateThumbprint: extra.certificateThumbprint,
      };
    }
    if (mode === "removeIisBinding") {
      return { siteName: extra.siteName, protocol: extra.protocol, port: extra.port, hostHeader: extra.hostHeader, exists: false, certificateThumbprint: null };
    }
    if (mode === "iisAppPoolStartMode") return { appPoolName: extra.appPoolName, startMode: "OnDemand" };
    if (mode === "setIisAppPoolStartMode") return { appPoolName: extra.appPoolName, startMode: extra.startMode === "alwaysrunning" ? "AlwaysRunning" : "OnDemand" };
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const state = await connector.getIisBindingState(serverRecord, credentials, { siteName: "Default Web Site", protocol: "http", port: 8080, hostHeader: "App.Example.Test" });
  assert.deepEqual(state, {
    siteName: "Default Web Site",
    protocol: "http",
    port: 8080,
    hostHeader: "app.example.test",
    exists: true,
    certificateThumbprint: null,
  });
  const added = await connector.addIisBinding(serverRecord, credentials, {
    siteName: "Default Web Site",
    protocol: "https",
    port: 8443,
    hostHeader: "secure.example.test",
    certificateThumbprint: thumbprint.toLowerCase(),
  });
  assert.equal(added.exists, true);
  assert.equal(added.certificateThumbprint, thumbprint);
  const removed = await connector.removeIisBinding(serverRecord, credentials, { siteName: "Default Web Site", protocol: "http", port: 8080, hostHeader: "app.example.test" });
  assert.equal(removed.exists, false);
  const startMode = await connector.getIisAppPoolStartMode(serverRecord, credentials, "DefaultAppPool");
  assert.equal(startMode.startMode, "ondemand");
  const changedStartMode = await connector.setIisAppPoolStartMode(serverRecord, credentials, "DefaultAppPool", "alwaysrunning");
  assert.equal(changedStartMode.startMode, "alwaysrunning");
  await assert.rejects(() => connector.getIisBindingState(serverRecord, credentials, { siteName: "Default Web Site", protocol: "ftp", port: 21, hostHeader: null }), /protocolo/);
  await assert.rejects(() => connector.getIisBindingState(serverRecord, credentials, { siteName: "Default Web Site", protocol: "http", port: 70000, hostHeader: null }), /puerto/);
  await assert.rejects(() => connector.getIisBindingState(serverRecord, credentials, { siteName: "Default Web Site", protocol: "http", port: 8080, hostHeader: "bad host" }), /host/);
  await assert.rejects(() => connector.addIisBinding(serverRecord, credentials, { siteName: "Default Web Site", protocol: "https", port: 8443, hostHeader: null, certificateThumbprint: null }), /requiere un certificado/);
  await assert.rejects(() => connector.addIisBinding(serverRecord, credentials, { siteName: "Default Web Site", protocol: "http", port: 8080, hostHeader: null, certificateThumbprint: thumbprint }), /no usa certificado/);
  await assert.rejects(() => connector.setIisAppPoolStartMode(serverRecord, credentials, "DefaultAppPool", "manual"), /modo de inicio/);
  assert.deepEqual(modes.map((entry) => entry.mode), ["iisBindingState", "addIisBinding", "removeIisBinding", "iisAppPoolStartMode", "setIisAppPoolStartMode"]);
});

test("WinRM: inventario IIS normaliza sitios, bindings, aplicaciones y pools", async () => {
  const connector = new WinRmConnector(async (_server, _credentials, mode) => {
    if (mode !== "iisInventory") return null;
    return {
      supported: true,
      sites: [{
        name: "Default Web Site",
        state: "Started",
        physicalPath: "C:\\inetpub\\wwwroot",
        logDirectory: "C:\\inetpub\\logs\\LogFiles",
        bindings: [{ protocol: "http", bindingInformation: "*:80:", certificateThumbprint: null, sslFlags: null }, { protocol: "https", bindingInformation: "*:443:", certificateThumbprint: "D".repeat(40), sslFlags: "1" }],
      }],
      appPools: [{ name: "DefaultAppPool", state: "Started", managedRuntimeVersion: "v4.0" }],
      applications: [{
        siteName: "Default Web Site",
        path: "/app",
        applicationPool: "AppPool",
        physicalPath: "C:\\inetpub\\app",
        enabledProtocols: "http",
      }],
    };
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const inventory = await connector.getIisInventory(serverRecord, credentials);
  assert.equal(inventory.supported, true);
  assert.deepEqual(inventory.sites, [{
    name: "Default Web Site",
    state: "started",
    physicalPath: "C:\\inetpub\\wwwroot",
    logDirectory: "C:\\inetpub\\logs\\LogFiles",
    bindings: [{ protocol: "http", bindingInformation: "*:80:", certificateThumbprint: null, sslFlags: null }, { protocol: "https", bindingInformation: "*:443:", certificateThumbprint: "D".repeat(40), sslFlags: "1" }],
  }]);
  assert.deepEqual(inventory.appPools, [{ name: "DefaultAppPool", state: "started", managedRuntimeVersion: "v4.0" }]);
  assert.deepEqual(inventory.applications, [{
    siteName: "Default Web Site",
    path: "/app",
    applicationPool: "AppPool",
    physicalPath: "C:\\inetpub\\app",
    enabledProtocols: "http",
  }]);
});

test("WinRM: perfiles de firewall y perfiles de red normalizan estado y validan entradas", async () => {
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "windowsFirewallProfiles") {
      return {
        supported: true,
        profiles: [
          { profile: "domain", enabled: true, defaultInboundAction: "Block", defaultOutboundAction: "Allow", logBlocked: true, logAllowed: false, logFileName: "C:\\log\\pfirewall.log", logMaxSizeKilobytes: 4096 },
          { profile: "private", enabled: false, defaultInboundAction: "block", defaultOutboundAction: "block", logBlocked: false, logAllowed: true, logFileName: null, logMaxSizeKilobytes: 1024 },
        ],
      };
    }
    if (mode === "windowsFirewallProfileState" || mode === "setWindowsFirewallProfileEnabled" || mode === "setWindowsFirewallProfileDefaults" || mode === "setWindowsFirewallProfileLogging") {
      return {
        profile: extra.profile,
        enabled: mode === "setWindowsFirewallProfileEnabled" ? extra.enabled : true,
        defaultInboundAction: extra.defaultInboundAction ?? "block",
        defaultOutboundAction: extra.defaultOutboundAction ?? "allow",
        logBlocked: extra.logBlocked ?? true,
        logAllowed: extra.logAllowed ?? false,
        logFileName: "C:\\log\\pfirewall.log",
        logMaxSizeKilobytes: extra.logMaxSizeKilobytes ?? 4096,
      };
    }
    if (mode === "windowsNetworkProfiles") {
      return {
        supported: true,
        profiles: [{ interfaceIndex: 1, name: "Ethernet", interfaceAlias: "Ethernet0", networkCategory: "DomainAuthenticated", ipv4Connectivity: "Internet", ipv6Connectivity: "NoTraffic" }],
      };
    }
    if (mode === "windowsNetworkProfileState" || mode === "setWindowsNetworkProfileCategory") {
      return {
        interfaceIndex: extra.interfaceIndex,
        name: "Ethernet",
        interfaceAlias: "Ethernet0",
        networkCategory: mode === "setWindowsNetworkProfileCategory" ? (extra.category === "private" ? "Private" : "Public") : "Public",
      };
    }
    throw new Error(`modo no esperado: ${mode}`);
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const profiles = await connector.listWindowsFirewallProfiles(serverRecord, credentials);
  assert.deepEqual(profiles.map((profile) => [profile.profile, profile.enabled, profile.defaultInboundAction, profile.defaultOutboundAction]), [["domain", true, "block", "allow"], ["private", false, "block", "block"]]);
  const profileState = await connector.getWindowsFirewallProfileState(serverRecord, credentials, "domain");
  assert.equal(profileState.logMaxSizeKilobytes, 4096);
  const disabled = await connector.setWindowsFirewallProfileEnabled(serverRecord, credentials, "public", false);
  assert.equal(disabled.enabled, false);
  const defaults = await connector.setWindowsFirewallProfileDefaults(serverRecord, credentials, "private", { defaultInboundAction: "block", defaultOutboundAction: "block" });
  assert.equal(defaults.defaultOutboundAction, "block");
  const logging = await connector.setWindowsFirewallProfileLogging(serverRecord, credentials, "domain", { logBlocked: true, logAllowed: false, logMaxSizeKilobytes: 8192 });
  assert.equal(logging.logMaxSizeKilobytes, 8192);

  const network = await connector.getWindowsNetworkProfiles(serverRecord, credentials);
  assert.deepEqual(network.profiles, [{ interfaceIndex: 1, name: "Ethernet", interfaceAlias: "Ethernet0", networkCategory: "domain", ipv4Connectivity: "Internet", ipv6Connectivity: "NoTraffic" }]);
  const category = await connector.setWindowsNetworkProfileCategory(serverRecord, credentials, 1, "private");
  assert.equal(category.networkCategory, "private");

  await assert.rejects(() => connector.getWindowsFirewallProfileState(serverRecord, credentials, "all"), /perfil de firewall no es válido/);
  await assert.rejects(() => connector.setWindowsFirewallProfileLogging(serverRecord, credentials, "public", { logBlocked: true, logAllowed: false, logMaxSizeKilobytes: 40000 }), /32767/);
  await assert.rejects(() => connector.getWindowsNetworkProfileState(serverRecord, credentials, 0), /índice de interfaz/);
  await assert.rejects(() => connector.setWindowsNetworkProfileCategory(serverRecord, credentials, 1, "domain"), /categoría/);
  assert.deepEqual(modes.map((entry) => entry.mode), ["windowsFirewallProfiles", "windowsFirewallProfileState", "setWindowsFirewallProfileEnabled", "setWindowsFirewallProfileDefaults", "setWindowsFirewallProfileLogging", "windowsNetworkProfiles", "setWindowsNetworkProfileCategory"]);
});

test("WinRM: detalles de Windows normalizan sistema, hardware, BIOS, licencias y discos", async () => {
  const connector = new WinRmConnector(async (_server, _credentials, mode) => {
    if (mode !== "windowsDetails") return null;
    return {
      supported: true,
      os: { caption: "Windows Server 2022 Datacenter", version: "10.0.20348", build: "20348", architecture: "64-bit", installedAt: "2026-01-01T00:00:00.000Z", lastBootAt: "2026-12-01T00:00:00.000Z" },
      hardware: { manufacturer: "Microsoft Corporation", model: "Virtual Machine", totalMemoryBytes: 17179869184, processorNames: ["Intel Xeon"] },
      bios: { manufacturer: "Microsoft Corporation", version: "Hyper-V UEFI Release v4.1", releaseDate: "2025-01-01T00:00:00.000Z" },
      licensing: [{ name: "Windows Server 2022", description: "Datacenter", licenseStatus: "1" }],
      physicalDisks: [{ index: 0, friendlyName: "Virtual Disk", mediaType: "Fixed hard disk media", sizeBytes: 137438953472, healthStatus: "OK" }],
    };
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const details = await connector.getWindowsDetails(serverRecord, credentials);
  assert.equal(details.supported, true);
  assert.equal(details.os?.caption, "Windows Server 2022 Datacenter");
  assert.equal(details.os?.build, "20348");
  assert.equal(details.hardware?.totalMemoryBytes, 17179869184);
  assert.deepEqual(details.hardware?.processorNames, ["Intel Xeon"]);
  assert.equal(details.bios?.version, "Hyper-V UEFI Release v4.1");
  assert.equal(details.licensing[0]?.licenseStatus, "1");
  assert.equal(details.physicalDisks[0]?.sizeBytes, 137438953472);
});

test("WinRM: ejecución de tarea programada normaliza estado y valida ruta", async () => {
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "scheduledTaskRunState") return { taskName: "Tarea", taskPath: "\\", state: "Ready", enabled: true };
    if (mode === "runScheduledTask") return { taskName: "Tarea", taskPath: "\\", state: "Ready", enabled: true };
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const state = await connector.getScheduledTaskRunState(serverRecord, credentials, "Tarea", "\\");
  assert.deepEqual(state, { taskName: "Tarea", taskPath: "\\", state: "Ready", enabled: true });
  const ran = await connector.runScheduledTask(serverRecord, credentials, "Tarea", "\\");
  assert.equal(ran.enabled, true);
  assert.deepEqual(modes.map((entry) => entry.mode), ["scheduledTaskRunState", "runScheduledTask"]);
  await assert.rejects(() => connector.runScheduledTask(serverRecord, credentials, "Tarea*", "\\"), /no es válido/);
  await assert.rejects(() => connector.runScheduledTask(serverRecord, credentials, "Tarea", "no-absoluta"), /no es válida/);
});

test("WinRM: snapshot y restauración de regla de firewall normalizan campos", async () => {
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "firewallRuleSnapshot") {
      return {
        name: extra.ruleName,
        enabled: true,
        direction: "Inbound",
        action: "Allow",
        profile: "Any",
        protocol: "TCP",
        localPort: "443",
        remoteAddress: "Any",
        program: "Any",
        service: "Any",
        description: "HTTPS",
      };
    }
    if (mode === "updateFirewallRule") {
      return { name: extra.ruleName, enabled: true, profile: extra.profile ?? "Any", direction: "Inbound", action: extra.action === "block" ? "Block" : "Allow" };
    }
    if (mode === "restoreFirewallRule") {
      return { name: extra.snapshot.name, enabled: extra.snapshot.enabled, profile: extra.snapshot.profile, direction: extra.snapshot.direction, action: extra.snapshot.action };
    }
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const snapshot = await connector.getFirewallRuleSnapshot(serverRecord, credentials, "Abrir HTTPS");
  assert.equal(snapshot.name, "Abrir HTTPS");
  assert.equal(snapshot.enabled, true);
  assert.equal(snapshot.protocol, "TCP");
  assert.equal(snapshot.localPort, "443");
  const updated = await connector.updateFirewallRule(serverRecord, credentials, "Abrir HTTPS", { action: "block" });
  assert.equal(updated.action, "Block");
  const restored = await connector.restoreFirewallRule(serverRecord, credentials, snapshot);
  assert.equal(restored.name, "Abrir HTTPS");
  assert.equal(restored.enabled, true);
  assert.equal(restored.action, "Allow");
  assert.deepEqual(modes.map((entry) => entry.mode), ["firewallRuleSnapshot", "updateFirewallRule", "restoreFirewallRule"]);
  await assert.rejects(() => connector.getFirewallRuleSnapshot(serverRecord, credentials, "Regla*"), /no es válido/);
  await assert.rejects(() => connector.updateFirewallRule(serverRecord, credentials, "Abrir HTTPS", {}), /al menos un cambio/);
  await assert.rejects(() => connector.updateFirewallRule(serverRecord, credentials, "Abrir HTTPS", { profile: "invalid" }), /perfil/);
  await assert.rejects(() => connector.restoreFirewallRule(serverRecord, credentials, { name: "Regla", enabled: true, direction: null, action: null, profile: null, protocol: null, localPort: null, remoteAddress: null, program: null, service: null, description: null }), /no es válido/);
});

test("WinRM: terminación de proceso valida PID, nombre y existencia", async () => {
  let alive = true;
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "windowsProcessState") return alive ? { pid: extra.pid, exists: true, name: "notepad.exe" } : { pid: extra.pid, exists: false, name: null };
    if (mode === "terminateWindowsProcess") {
      alive = false;
      return { pid: extra.pid, exists: false, name: null };
    }
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const state = await connector.getWindowsProcessState(serverRecord, credentials, 4321);
  assert.deepEqual(state, { pid: 4321, exists: true, name: "notepad.exe" });
  await assert.rejects(() => connector.terminateWindowsProcess(serverRecord, credentials, 4321, "calc.exe"), /PID no corresponde/);
  await assert.rejects(() => connector.terminateWindowsProcess(serverRecord, credentials, 4321, "lsass.exe"), /no es válido/);
  await assert.rejects(() => connector.getWindowsProcessState(serverRecord, credentials, 0), /PID/);
  const terminated = await connector.terminateWindowsProcess(serverRecord, credentials, 4321, "notepad.exe");
  assert.equal(terminated.exists, false);
  assert.deepEqual(modes.map((entry) => entry.mode), ["windowsProcessState", "windowsProcessState", "windowsProcessState", "terminateWindowsProcess"]);
});

test("WinRM: crear, actualizar, restaurar y eliminar tareas programadas valida definición", async () => {
  let storedXml = null;
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "scheduledTaskSnapshot") return storedXml ? { exists: true, xml: storedXml } : { exists: false, xml: null };
    if (mode === "registerScheduledTask") {
      storedXml = `<Task><Command>${extra.program}</Command></Task>`;
      return { taskName: extra.taskName, taskPath: extra.taskPath, state: "Ready", enabled: true };
    }
    if (mode === "restoreScheduledTask") {
      storedXml = extra.xml;
      return { taskName: extra.taskName, taskPath: extra.taskPath, state: "Ready", enabled: true };
    }
    if (mode === "unregisterScheduledTask") {
      if (!storedXml) throw new Error("Tarea no encontrada");
      storedXml = null;
      return true;
    }
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const definition = {
    taskName: "Tarea WinRM", taskPath: "\\", program: "C:\\Windows\\System32\\notepad.exe",
    arguments: "--demo", triggerType: "daily", startTime: "03:30",
  };
  const empty = await connector.getScheduledTaskSnapshot(serverRecord, credentials, "Tarea WinRM", "\\");
  assert.deepEqual(empty, { exists: false, xml: null });
  const created = await connector.registerScheduledTask(serverRecord, credentials, definition, false);
  assert.equal(created.enabled, true);
  const snapshot = await connector.getScheduledTaskSnapshot(serverRecord, credentials, "Tarea WinRM", "\\");
  assert.equal(snapshot.exists, true);
  assert.match(snapshot.xml, /Command/);
  await connector.restoreScheduledTask(serverRecord, credentials, "Tarea WinRM", "\\", "<Task><Restored /></Task>");
  await connector.unregisterScheduledTask(serverRecord, credentials, "Tarea WinRM", "\\");
  const afterDelete = await connector.getScheduledTaskSnapshot(serverRecord, credentials, "Tarea WinRM", "\\");
  assert.equal(afterDelete.exists, false);
  await assert.rejects(() => connector.registerScheduledTask(serverRecord, credentials, { ...definition, program: "C:\\Windows\\System32\\powershell.exe" }, false), /no es válido/);
  await assert.rejects(() => connector.registerScheduledTask(serverRecord, credentials, { ...definition, triggerType: "daily", startTime: null }, false), /hora diaria/);
  await assert.rejects(() => connector.registerScheduledTask(serverRecord, credentials, { ...definition, program: "notepad.exe" }, false), /no es válido/);
  assert.ok(modes.some((entry) => entry.mode === "registerScheduledTask" && entry.extra.force === false));
});

test("WinRM: acción de energía programada valida entradas y normaliza estado", async () => {
  const modes = [];
  let scheduled = null;
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "scheduledPowerAction") {
      return scheduled ?? { scheduled: false, action: null, scheduledAt: null };
    }
    if (mode === "schedulePowerAction") {
      if (extra.action === "shutdown") return { scheduled: true, action: "restart", scheduledAt: "2026-12-27T01:00:00.000Z" };
      scheduled = { scheduled: true, action: extra.action, scheduledAt: "2026-12-27T01:00:00.000Z" };
      return scheduled;
    }
    if (mode === "cancelScheduledPowerAction") {
      scheduled = null;
      return { scheduled: false, action: null, scheduledAt: null };
    }
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };
  assert.deepEqual(await connector.getScheduledPowerAction(serverRecord, credentials), { scheduled: false, action: null, scheduledAt: null });
  assert.deepEqual(await connector.schedulePowerAction(serverRecord, credentials, { action: "restart", delaySeconds: 60 }), {
    scheduled: true, action: "restart", scheduledAt: "2026-12-27T01:00:00.000Z",
  });
  assert.deepEqual(await connector.getScheduledPowerAction(serverRecord, credentials), {
    scheduled: true, action: "restart", scheduledAt: "2026-12-27T01:00:00.000Z",
  });
  await assert.rejects(
    () => connector.schedulePowerAction(serverRecord, credentials, { action: "shutdown", delaySeconds: 60 }),
    /no confirmó la programación/,
  );
  await assert.rejects(() => connector.schedulePowerAction(serverRecord, credentials, { action: "restart", delaySeconds: 5 }), /entre 30 y 3600/);
  await assert.rejects(
    () => connector.schedulePowerAction(serverRecord, credentials, { action: "restart", delaySeconds: 99999 }),
    /entre 30 y 3600/,
  );
  assert.deepEqual(await connector.cancelScheduledPowerAction(serverRecord, credentials), { scheduled: false, action: null, scheduledAt: null });
  assert.deepEqual(modes.map((entry) => entry.mode), [
    "scheduledPowerAction", "schedulePowerAction", "scheduledPowerAction", "schedulePowerAction", "cancelScheduledPowerAction",
  ]);
});

test("WinRM: valores de Registro allowlisted validan configuración y normalizan DWORD", async () => {
  const modes = [];
  let stored = null;
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "windowsRegistryValue") return stored ?? { setting: extra.setting, exists: false, value: null };
    if (mode === "setWindowsRegistryValue") {
      stored = extra.state.exists ? { setting: extra.setting, exists: true, value: extra.state.value } : { setting: extra.setting, exists: false, value: null };
      return stored;
    }
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };
  assert.deepEqual(await connector.getWindowsRegistryValue(serverRecord, credentials, "clear_pagefile_at_shutdown"), {
    setting: "clear_pagefile_at_shutdown", exists: false, value: null,
  });
  assert.deepEqual(await connector.setWindowsRegistryValue(serverRecord, credentials, "limit_blank_password_use", { exists: true, value: 1 }), {
    setting: "limit_blank_password_use", exists: true, value: 1,
  });
  assert.deepEqual(await connector.setWindowsRegistryValue(serverRecord, credentials, "limit_blank_password_use", { exists: false, value: null }), {
    setting: "limit_blank_password_use", exists: false, value: null,
  });
  await assert.rejects(
    () => connector.getWindowsRegistryValue(serverRecord, credentials, "HKLM\\SAM\\SAM"),
    /no está permitida/,
  );
  await assert.rejects(
    () => connector.setWindowsRegistryValue(serverRecord, credentials, "clear_pagefile_at_shutdown", { exists: true, value: 2 }),
    /debe ser 0 o 1/,
  );
  assert.deepEqual(modes.map((entry) => entry.mode), ["windowsRegistryValue", "setWindowsRegistryValue", "setWindowsRegistryValue"]);
});

test("WinRM: estado e instalación de actualizaciones Windows valida KB y normaliza resultados", async () => {
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "windowsUpdateStatus") {
      return { updates: extra.kbArticleIds.map((kb) => ({ kb: kb.toLowerCase(), title: "Parche de prueba", pending: true, installed: false })) };
    }
    if (mode === "installWindowsUpdates") return { installed: extra.kbArticleIds, rebootRequired: true };
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const status = await connector.getWindowsUpdateStatus(serverRecord, credentials, ["kb5031234"]);
  assert.deepEqual(status, { updates: [{ kb: "KB5031234", title: "Parche de prueba", pending: true, installed: false }] });
  const installed = await connector.installWindowsUpdates(serverRecord, credentials, ["kb5031234", "KB5035678"]);
  assert.deepEqual(installed, { installed: ["KB5031234", "KB5035678"], rebootRequired: true });
  await assert.rejects(() => connector.getWindowsUpdateStatus(serverRecord, credentials, ["KB123"]), /KB no es válido/);
  await assert.rejects(() => connector.getWindowsUpdateStatus(serverRecord, credentials, ["KB5031234", "kb5031234"]), /No repitas/);
  await assert.rejects(() => connector.installWindowsUpdates(serverRecord, credentials, []), /entre 1 y 10/);
  assert.deepEqual(modes.map((entry) => entry.mode), ["windowsUpdateStatus", "installWindowsUpdates"]);
});

test("WinRM: cumplimiento de actualizaciones y instalación por categoría normalizan y validan", async () => {
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "windowsUpdateCompliance") {
      return {
        supported: true,
        pending: [{
          kb: "kb5031234",
          title: "Actualización de seguridad",
          categories: ["Security Updates"],
          categoryIds: ["0fa1201d-4330-4fa8-8ae9-b877473b6441"],
          severity: "Critical",
          severityKey: "Critical",
          requiresReboot: "True",
          isDownloaded: false,
          eulaAccepted: true,
          sizeBytes: "2048",
        }],
        history: [{ title: "Instalada", date: "2026-12-20T10:00:00.000Z", operation: "1", resultCode: "2", kb: "kb5030000" }],
        rebootRequired: "True",
        truncated: false,
        lastSearchAt: "2026-12-27T10:00:00.000Z",
      };
    }
    if (mode === "installWindowsUpdatesByCategory") return { installed: ["KB5031234"], rebootRequired: true };
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const compliance = await connector.getWindowsUpdateCompliance(serverRecord, credentials);
  assert.equal(compliance.supported, true);
  assert.equal(compliance.rebootRequired, true);
  assert.equal(compliance.truncated, false);
  assert.equal(compliance.lastSearchAt, "2026-12-27T10:00:00.000Z");
  assert.deepEqual(compliance.pending, [{
    kb: "kb5031234",
    title: "Actualización de seguridad",
    categories: ["Security Updates"],
    categoryIds: ["0fa1201d-4330-4fa8-8ae9-b877473b6441"],
    severity: "Critical",
    severityKey: "critical",
    requiresReboot: true,
    isDownloaded: false,
    eulaAccepted: true,
    sizeBytes: 2048,
  }]);
  assert.deepEqual(compliance.history, [{ title: "Instalada", date: "2026-12-20T10:00:00.000Z", operation: "1", resultCode: "2", kb: "kb5030000" }]);
  const installed = await connector.installWindowsUpdatesByCategory(serverRecord, credentials, { category: "security", maxUpdates: 5 });
  assert.deepEqual(installed, { installed: ["KB5031234"], rebootRequired: true });
  await assert.rejects(() => connector.installWindowsUpdatesByCategory(serverRecord, credentials, { category: "drivers", maxUpdates: 5 }), /categoría/);
  await assert.rejects(() => connector.installWindowsUpdatesByCategory(serverRecord, credentials, { category: "security", maxUpdates: 21 }), /entre 1 y 20/);
  assert.deepEqual(modes.map((entry) => entry.mode), ["windowsUpdateCompliance", "installWindowsUpdatesByCategory"]);
  assert.deepEqual(modes[1].extra, { category: "security", maxUpdates: 5 });
});

test("WinRM: almacenamiento normaliza discos, cuotas y extensión de volumen y valida entradas", async () => {
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "windowsDisks") {
      return {
        supported: true,
        smartAvailable: "True",
        disks: [{
          number: "0",
          friendlyName: "Virtual Disk",
          serialNumber: "SN-001",
          mediaType: "SSD",
          busType: "SATA",
          sizeBytes: "100000",
          healthStatus: "Healthy",
          operationalStatus: "OK",
          usage: "Auto-Select",
          firmwareVersion: "1.0",
          temperatureCelsius: "35",
          wearPercent: "4",
          powerOnHours: "1234",
          readErrorsTotal: "0",
          writeErrorsTotal: "2",
        }],
      };
    }
    if (mode === "windowsDiskQuotas") {
      return {
        supported: true,
        quotasAvailable: true,
        quotas: [{ volume: "C:", user: "SERVER\\operador", usedBytes: "4096", limitBytes: "8192", warningLimitBytes: "6144", status: "2" }],
      };
    }
    if (mode === "windowsVolumeExtendState" || mode === "extendWindowsVolume") {
      const exists = extra.driveLetter !== "Z";
      return {
        driveLetter: extra.driveLetter,
        exists,
        sizeBytes: exists ? (mode === "extendWindowsVolume" ? extra.sizeBytes : "10737418240") : null,
        maxSupportedBytes: exists ? "53687091200" : null,
        fileSystem: exists ? "NTFS" : null,
        partitionNumber: exists ? "2" : null,
      };
    }
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const disks = await connector.getWindowsDisksInventory(serverRecord, credentials);
  assert.equal(disks.smartAvailable, true);
  assert.deepEqual(disks.disks, [{
    number: 0,
    friendlyName: "Virtual Disk",
    serialNumber: "SN-001",
    mediaType: "SSD",
    busType: "SATA",
    sizeBytes: 100000,
    healthStatus: "Healthy",
    operationalStatus: "OK",
    usage: "Auto-Select",
    firmwareVersion: "1.0",
    temperatureCelsius: 35,
    wearPercent: 4,
    powerOnHours: 1234,
    readErrorsTotal: 0,
    writeErrorsTotal: 2,
  }]);
  const quotas = await connector.getWindowsDiskQuotasInventory(serverRecord, credentials);
  assert.deepEqual(quotas, {
    supported: true,
    quotasAvailable: true,
    quotas: [{ volume: "C:", user: "SERVER\\operador", usedBytes: 4096, limitBytes: 8192, warningLimitBytes: 6144, status: "2" }],
  });
  const volumeState = await connector.getWindowsVolumeExtendState(serverRecord, credentials, "d:");
  assert.deepEqual(volumeState, {
    driveLetter: "D",
    exists: true,
    sizeBytes: 10737418240,
    maxSupportedBytes: 53687091200,
    fileSystem: "NTFS",
    partitionNumber: 2,
  });
  const extended = await connector.extendWindowsVolume(serverRecord, credentials, "d:", 21474836480);
  assert.equal(extended.sizeBytes, 21474836480);
  const missing = await connector.getWindowsVolumeExtendState(serverRecord, credentials, "Z");
  assert.equal(missing.exists, false);
  assert.equal(missing.sizeBytes, null);
  await assert.rejects(() => connector.getWindowsVolumeExtendState(serverRecord, credentials, "CC"), /letra de volumen/);
  await assert.rejects(() => connector.extendWindowsVolume(serverRecord, credentials, "D", 0), /tamaño de volumen/);
  assert.deepEqual(modes.map((entry) => entry.mode), ["windowsDisks", "windowsDiskQuotas", "windowsVolumeExtendState", "extendWindowsVolume", "windowsVolumeExtendState"]);
  assert.deepEqual(modes[3].extra, { driveLetter: "D", sizeBytes: 21474836480 });
});

test("WinRM: certificados normalizan inventario/estado y validan huella, PFX y contraseña", async () => {
  const modes = [];
  const thumbprint = "A".repeat(40);
  const pfxBase64 = Buffer.from("infraops-pfx-fixture-payload-".repeat(10)).toString("base64");
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "windowsCertificates") {
      return {
        supported: true,
        certificates: [{
          store: "LocalMachine\\My",
          thumbprint: thumbprint.toLowerCase(),
          subject: "CN=server.test",
          issuer: "CN=Test CA",
          serialNumber: "01",
          notBefore: "2026-01-01T00:00:00.000Z",
          notAfter: "2027-01-01T00:00:00.000Z",
          daysRemaining: "370",
          hasPrivateKey: "True",
          friendlyName: "Web TLS",
        }],
      };
    }
    if (mode === "windowsCertificateState") {
      const exists = extra.thumbprint === thumbprint;
      return { store: "my", thumbprint: extra.thumbprint, exists, subject: exists ? "CN=server.test" : null, notAfter: exists ? "2027-01-01T00:00:00.000Z" : null, hasPrivateKey: exists };
    }
    if (mode === "importWindowsCertificate") {
      return { store: "my", thumbprint: extra.thumbprint, exists: true, subject: "CN=server.test", notAfter: "2027-01-01T00:00:00.000Z", hasPrivateKey: true };
    }
    if (mode === "removeWindowsCertificate") {
      return { store: "my", thumbprint: extra.thumbprint, exists: false, subject: null, notAfter: null, hasPrivateKey: false };
    }
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const inventory = await connector.getWindowsCertificates(serverRecord, credentials);
  assert.equal(inventory.supported, true);
  assert.deepEqual(inventory.certificates, [{
    store: "LocalMachine\\My",
    thumbprint,
    subject: "CN=server.test",
    issuer: "CN=Test CA",
    serialNumber: "01",
    notBefore: "2026-01-01T00:00:00.000Z",
    notAfter: "2027-01-01T00:00:00.000Z",
    daysRemaining: 370,
    hasPrivateKey: true,
    friendlyName: "Web TLS",
  }]);
  const existing = await connector.getWindowsCertificateState(serverRecord, credentials, thumbprint.toLowerCase());
  assert.equal(existing.exists, true);
  assert.equal(existing.thumbprint, thumbprint);
  const imported = await connector.importWindowsCertificate(serverRecord, credentials, { thumbprint, pfxBase64, password: "PfxPassword-123" });
  assert.equal(imported.exists, true);
  const removed = await connector.removeWindowsCertificate(serverRecord, credentials, thumbprint);
  assert.equal(removed.exists, false);
  await assert.rejects(() => connector.getWindowsCertificateState(serverRecord, credentials, "xyz"), /huella/);
  await assert.rejects(() => connector.importWindowsCertificate(serverRecord, credentials, { thumbprint, pfxBase64: "!!!" , password: "PfxPassword-123" }), /base64/);
  await assert.rejects(() => connector.importWindowsCertificate(serverRecord, credentials, { thumbprint, pfxBase64, password: "" }), /contraseña/);
  assert.deepEqual(modes.map((entry) => entry.mode), ["windowsCertificates", "windowsCertificateState", "importWindowsCertificate", "removeWindowsCertificate"]);
});

test("SSH: operaciones Linux de sysctl y systemd usan comandos fijos y validan parámetros", async () => {
  const commands = [];
  let unitEnabled = true;
  let unitActive = true;
  const connector = new SshConnector(async (_server, _credentials, command) => {
    commands.push(command);
    if (command.startsWith("sysctl -n ")) return "60\n";
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-sysctl-helper set ")) return "";
    if (command.startsWith("systemctl is-enabled ")) return `${unitEnabled ? "enabled" : "disabled"}\n`;
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-service-helper disable ")) { unitEnabled = false; return ""; }
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-service-helper enable ")) { unitEnabled = true; return ""; }
    if (command.startsWith("systemctl is-active ")) return `${unitActive ? "active" : "inactive"}\n`;
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-service-helper stop ")) { unitActive = false; return ""; }
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-service-helper start ") || command.startsWith("sudo -n /usr/local/sbin/infraops-service-helper restart ") || command.startsWith("sudo -n /usr/local/sbin/infraops-service-helper reload ")) { unitActive = true; return ""; }
    throw new Error(`comando no esperado: ${command}`);
  });
  const serverRecord = { ...linuxServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const initial = await connector.getSysctlValue(serverRecord, credentials, "vm.swappiness");
  assert.deepEqual(initial, { key: "vm.swappiness", value: "60" });
  const changed = await connector.setSysctlValue(serverRecord, credentials, "vm.swappiness", "10");
  assert.equal(changed.value, "60");
  const disabled = await connector.setSystemdUnitEnabled(serverRecord, credentials, "nginx.service", false);
  assert.equal(disabled.enabled, false);
  assert.equal(disabled.state, "disabled");
  const enabled = await connector.setSystemdUnitEnabled(serverRecord, credentials, "nginx.service", true);
  assert.equal(enabled.enabled, true);
  const stopped = await connector.setSystemdUnitActive(serverRecord, credentials, "nginx.service", "stop");
  assert.equal(stopped.active, false);
  const restarted = await connector.setSystemdUnitActive(serverRecord, credentials, "nginx.service", "restart");
  assert.equal(restarted.active, true);
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-sysctl-helper set vm.swappiness 10"));
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-service-helper disable nginx.service"));
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-service-helper enable nginx.service"));
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-service-helper stop nginx.service"));
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-service-helper restart nginx.service"));
  await assert.rejects(() => connector.getSysctlValue(serverRecord, credentials, "vm.swappiness; rm -rf /"), /no válida/);
  await assert.rejects(() => connector.setSysctlValue(serverRecord, credentials, "vm.swappiness", "10; reboot"), /no válido/);
  await assert.rejects(() => connector.setSystemdUnitEnabled(serverRecord, credentials, "../nginx.service", true), /no válida/);
  await assert.rejects(() => connector.setSystemdUnitActive(serverRecord, credentials, "nginx.service", "mask"), /no válida/);
});

test("SSH: firewall Linux usa ufw y firewalld con comandos fijos y valida puerto y protocolo", async () => {
  const commands = [];
  let backend = "ufw";
  let ufwActive = true;
  let ufwRule = false;
  let firewalldActive = true;
  let firewalldRule = false;
  const connector = new SshConnector(async (_server, _credentials, command) => {
    commands.push(command);
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-firewall-helper rules")) {
      return "Status: active\n\nTo Action From\n-- ------ ----\n[ 1] 22/tcp ALLOW IN Anywhere\n";
    }
    if (command === "sudo -n /usr/local/sbin/infraops-firewall-helper backend 2>/dev/null || true") return `${backend}\n`;
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-firewall-helper port-read 8080 tcp")) {
      if (backend === "ufw") {
        if (!ufwActive) return "Status: inactive\n";
        return `Status: active\n\nTo Action From\n-- ------ ----\n22/tcp ALLOW IN Anywhere\n${ufwRule ? "8080/tcp ALLOW IN Anywhere\n" : ""}`;
      }
      return `STATE=${firewalldActive ? "running" : "not running"}\nPERMANENT=${firewalldRule ? "yes" : "no"}\n`;
    }
    if (command === "sudo -n /usr/local/sbin/infraops-firewall-helper port-set 8080 tcp 1") {
      if (backend === "ufw") ufwRule = true; else firewalldRule = true;
      return "";
    }
    if (command === "sudo -n /usr/local/sbin/infraops-firewall-helper port-set 8080 tcp 0") {
      if (backend === "ufw") ufwRule = false; else firewalldRule = false;
      return "";
    }
    throw new Error(`comando no esperado: ${command}`);
  });
  const serverRecord = { ...linuxServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const rule = { port: 8080, protocol: "tcp" };

  const listed = await connector.listFirewallRules(serverRecord, credentials, 10);
  assert.equal(listed.length, 1);
  assert.equal(listed[0].action, "ALLOW");
  const initial = await connector.getLinuxFirewallPortState(serverRecord, credentials, rule);
  assert.deepEqual(initial, { port: 8080, protocol: "tcp", backend: "ufw", active: true, present: false });
  const added = await connector.setLinuxFirewallPortState(serverRecord, credentials, rule, true);
  assert.equal(added.present, true);
  const removed = await connector.setLinuxFirewallPortState(serverRecord, credentials, rule, false);
  assert.equal(removed.present, false);
  ufwActive = false;
  const inactive = await connector.getLinuxFirewallPortState(serverRecord, credentials, rule);
  assert.equal(inactive.active, false);

  backend = "firewalld";
  const firewalldInitial = await connector.getLinuxFirewallPortState(serverRecord, credentials, rule);
  assert.deepEqual(firewalldInitial, { port: 8080, protocol: "tcp", backend: "firewalld", active: true, present: false });
  const firewalldAdded = await connector.setLinuxFirewallPortState(serverRecord, credentials, rule, true);
  assert.equal(firewalldAdded.present, true);
  const firewalldRemoved = await connector.setLinuxFirewallPortState(serverRecord, credentials, rule, false);
  assert.equal(firewalldRemoved.present, false);
  firewalldActive = false;
  const firewalldInactive = await connector.getLinuxFirewallPortState(serverRecord, credentials, rule);
  assert.equal(firewalldInactive.active, false);

  assert.ok(commands.some((command) => command.startsWith("sudo -n /usr/local/sbin/infraops-firewall-helper rules")));
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-firewall-helper port-set 8080 tcp 1"));
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-firewall-helper port-set 8080 tcp 0"));
  assert.ok(commands.some((command) => command === "sudo -n /usr/local/sbin/infraops-firewall-helper port-read 8080 tcp 2>/dev/null || true"));
  await assert.rejects(() => connector.getLinuxFirewallPortState(serverRecord, credentials, { port: 70000, protocol: "tcp" }), /puerto/);
  await assert.rejects(() => connector.getLinuxFirewallPortState(serverRecord, credentials, { port: 8080, protocol: "icmp" }), /protocolo/);
  await assert.rejects(() => connector.setLinuxFirewallPortState(serverRecord, credentials, { port: 0, protocol: "tcp" }, true), /puerto/);
  await assert.rejects(() => connector.setLinuxFirewallPortState(serverRecord, credentials, rule, "yes"), /estado/);
});

test("SSH: paquetes Linux usan apt, dnf o zypper con comandos fijos y validan nombres", async () => {
  const commands = [];
  let manager = "apt";
  let installed = false;
  let securityUpdates = true;
  let cachePopulated = true;
  const connector = new SshConnector(async (_server, _credentials, command) => {
    commands.push(command);
    if (command.startsWith("if command -v apt-get")) return `${manager}\n`;
    if (command.startsWith("dpkg-query -W")) return installed ? "install ok installed|1.2.3-1\n" : "";
    if (command === "sudo -n /usr/local/sbin/infraops-package-helper install tree") { installed = true; return ""; }
    if (command === "sudo -n /usr/local/sbin/infraops-package-helper remove tree") { installed = false; return ""; }
    if (command.includes("apt-get -s upgrade")) {
      return securityUpdates
        ? "Inst openssl [3.0.0-1] (3.0.1-1 Ubuntu:24.04/noble-security [amd64])\nInst curl [8.0-1] (8.1-1 Ubuntu:24.04/noble-updates [amd64])\n"
        : "";
    }
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-package-helper security-update")) { securityUpdates = false; return ""; }
    if (command.startsWith("find '/var/cache/apt/archives'")) return cachePopulated ? "populated\n" : "empty\n";
    if (command === "sudo -n /usr/local/sbin/infraops-package-helper clean-cache") { cachePopulated = false; return ""; }
    if (command.includes("apt list --upgradable")) return "tree|1.0|1.1|noble-updates\n";
    throw new Error(`comando no esperado: ${command}`);
  });
  const serverRecord = { ...linuxServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const initial = await connector.getLinuxPackageState(serverRecord, credentials, "tree");
  assert.deepEqual(initial, { packageName: "tree", manager: "apt", installed: false, version: null });
  const installedState = await connector.setLinuxPackageState(serverRecord, credentials, "tree", true);
  assert.equal(installedState.installed, true);
  assert.equal(installedState.version, "1.2.3-1");
  const removedState = await connector.setLinuxPackageState(serverRecord, credentials, "tree", false);
  assert.equal(removedState.installed, false);
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-package-helper install tree"));
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-package-helper remove tree"));

  const securityState = await connector.getLinuxSecurityUpdates(serverRecord, credentials);
  assert.deepEqual(securityState, {
    manager: "apt",
    updates: [{ name: "openssl", currentVersion: "3.0.0-1", availableVersion: "3.0.1-1", repository: "Ubuntu:24.04/noble-security" }],
  });
  const securityApplied = await connector.applyLinuxSecurityUpdates(serverRecord, credentials);
  assert.deepEqual(securityApplied, { manager: "apt", updates: [] });
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-package-helper security-update openssl"));

  const cacheState = await connector.getLinuxPackageCacheState(serverRecord, credentials);
  assert.deepEqual(cacheState, { manager: "apt", populated: true });
  const cleaned = await connector.cleanLinuxPackageCache(serverRecord, credentials);
  assert.deepEqual(cleaned, { manager: "apt", populated: false });
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-package-helper clean-cache"));
  assert.ok(commands.some((command) => command.includes("-name '*.deb'") && command.includes("/var/cache/apt/archives")));

  const pending = await connector.pendingUpdates(serverRecord, credentials);
  assert.deepEqual(pending, [{ name: "tree", currentVersion: "1.0", availableVersion: "1.1", repository: "noble-updates" }]);

  manager = "zypper";
  const zypperCommands = [];
  const zypper = new SshConnector(async (_server, _credentials, command) => {
    zypperCommands.push(command);
    if (command.startsWith("if command -v apt-get")) return "zypper\n";
    if (command.startsWith("rpm -q --quiet")) return "1.0-1\n";
    if (command.includes("zypper -q list-patches")) return "repo | SUSE-SLE-15-SP5-2024-1 | 1 | security | Needed | fix\n";
    if (command === "sudo -n /usr/local/sbin/infraops-package-helper security-update") return "";
    throw new Error(`comando no esperado: ${command}`);
  });
  const zypperState = await zypper.getLinuxPackageState(serverRecord, credentials, "tree");
  assert.deepEqual(zypperState, { packageName: "tree", manager: "zypper", installed: true, version: "1.0-1" });
  const zypperSecurity = await zypper.getLinuxSecurityUpdates(serverRecord, credentials);
  assert.equal(zypperSecurity.updates[0].name, "SUSE-SLE-15-SP5-2024-1");
  await zypper.applyLinuxSecurityUpdates(serverRecord, credentials);
  assert.ok(zypperCommands.includes("sudo -n /usr/local/sbin/infraops-package-helper security-update"));

  const unsupported = new SshConnector(async () => "");
  await assert.rejects(() => unsupported.getLinuxPackageState(serverRecord, credentials, "tree"), /gestor de paquetes/);
  await assert.rejects(() => connector.getLinuxPackageState(serverRecord, credentials, "../tree"), /no es válido/);
  await assert.rejects(() => connector.setLinuxPackageState(serverRecord, credentials, "tree", "yes"), /estado/);
});

test("SSH: acceso Linux gestiona usuarios, grupos y directivas OpenSSH con comandos fijos", async () => {
  const commands = [];
  let userExists = false;
  let userShell = "/bin/bash";
  let userLocked = false;
  let groupExists = false;
  let groupMembers = [];
  let sshValue = "6";
  let dropIn = null;
  const decodeWritten = (command) => {
    const match = /dropin-write maxauthtries '([^']+)'$/.exec(command);
    return match ? Buffer.from(match[1], "base64").toString("utf8") : null;
  };
  const connector = new SshConnector(async (_server, _credentials, command) => {
    commands.push(command);
    if (command.startsWith("getent passwd ")) {
      return userExists ? `operador_demo:x:1001:1001::/home/operador_demo:${userShell}\n` : "";
    }
    if (command.includes("sudo -n /usr/local/sbin/infraops-access-helper user-status ")) return userExists ? `operador_demo ${userLocked ? "L" : "P"} 2026-01-01\n` : "";
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-access-helper user-create ")) { userExists = true; userShell = "/bin/bash"; userLocked = true; return ""; }
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-access-helper user-delete ")) { userExists = false; return ""; }
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-access-helper user-lock ")) { userLocked = command.endsWith(" 1"); return ""; }
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-access-helper user-shell ")) { userShell = "/usr/sbin/nologin"; return ""; }
    if (command.startsWith("getent group ")) {
      return groupExists ? `operadores_demo:x:1002:${groupMembers.join(",")}\n` : "";
    }
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-access-helper group-create ")) { groupExists = true; groupMembers = []; return ""; }
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-access-helper group-delete ")) { groupExists = false; return ""; }
    if (command === "sudo -n /usr/local/sbin/infraops-access-helper group-member add operador_demo operadores_demo") { groupMembers = ["operador_demo"]; return ""; }
    if (command === "sudo -n /usr/local/sbin/infraops-access-helper group-member remove operador_demo operadores_demo") { groupMembers = []; return ""; }
    if (command === "sudo -n /usr/local/sbin/infraops-ssh-helper directives 2>/dev/null | grep -i '^maxauthtries ' || true") return `maxauthtries ${sshValue}\n`;
    if (command === "sudo -n /usr/local/sbin/infraops-ssh-helper directives 2>/dev/null || true") return "permitrootlogin prohibit-password\npasswordauthentication yes\nport 22\n";
    if (command === "sudo -n /usr/local/sbin/infraops-ssh-helper dropin-read maxauthtries 2>/dev/null || true") return dropIn ?? "";
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-ssh-helper dropin-write maxauthtries ")) {
      dropIn = decodeWritten(command);
      sshValue = (dropIn ?? "").trim().split(/\s+/)[1] ?? "6";
      return "";
    }
    if (command === "sudo -n /usr/local/sbin/infraops-ssh-helper dropin-remove maxauthtries") { dropIn = null; sshValue = "6"; return ""; }
    if (command === "sudo -n /usr/local/sbin/infraops-ssh-helper test") return "";
    if (command === "sudo -n /usr/local/sbin/infraops-service-helper reload ssh.service 2>/dev/null || sudo -n /usr/local/sbin/infraops-service-helper reload sshd.service") return "";
    if (command.startsWith("for f in /etc/ssh/ssh_host_")) return "256 SHA256:fixture root@infraops (ED25519)\n";
    throw new Error(`comando no esperado: ${command}`);
  });
  const serverRecord = { ...linuxServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const missingUser = await connector.getLinuxUserState(serverRecord, credentials, "operador_demo");
  assert.equal(missingUser.exists, false);
  const created = await connector.createLinuxUser(serverRecord, credentials, { userName: "operador_demo", shell: "/bin/bash", createHome: true });
  assert.equal(created.exists, true);
  assert.equal(created.uid, 1001);
  assert.equal(created.locked, true);
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-access-helper user-create operador_demo m '/bin/bash'"));
  const unlocked = await connector.setLinuxUserLocked(serverRecord, credentials, "operador_demo", false);
  assert.equal(unlocked.locked, false);
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-access-helper user-lock operador_demo 0"));
  const shellChanged = await connector.setLinuxUserShell(serverRecord, credentials, "operador_demo", "/usr/sbin/nologin");
  assert.equal(shellChanged.shell, "/usr/sbin/nologin");
  const deleted = await connector.deleteLinuxUser(serverRecord, credentials, "operador_demo", true);
  assert.equal(deleted.exists, false);
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-access-helper user-delete operador_demo 1"));

  const createdGroup = await connector.createLinuxGroup(serverRecord, credentials, "operadores_demo");
  assert.equal(createdGroup.exists, true);
  assert.equal(createdGroup.gid, 1002);
  const withMember = await connector.setLinuxGroupMember(serverRecord, credentials, "operadores_demo", "operador_demo", true);
  assert.deepEqual(withMember.members, ["operador_demo"]);
  const withoutMember = await connector.setLinuxGroupMember(serverRecord, credentials, "operadores_demo", "operador_demo", false);
  assert.deepEqual(withoutMember.members, []);
  const deletedGroup = await connector.deleteLinuxGroup(serverRecord, credentials, "operadores_demo");
  assert.equal(deletedGroup.exists, false);
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-access-helper group-delete operadores_demo"));

  const sshInitial = await connector.getLinuxSshDirectiveState(serverRecord, credentials, "maxauthtries");
  assert.equal(sshInitial.value, "6");
  assert.equal(sshInitial.dropInContent, null);
  const sshChanged = await connector.setLinuxSshDropIn(serverRecord, credentials, "maxauthtries", "maxauthtries 3\n");
  assert.equal(sshChanged.value, "3");
  assert.equal(sshChanged.dropInContent, "maxauthtries 3\n");
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-ssh-helper test"));
  const sshRestored = await connector.setLinuxSshDropIn(serverRecord, credentials, "maxauthtries", null);
  assert.equal(sshRestored.value, "6");
  assert.equal(sshRestored.dropInContent, null);
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-ssh-helper dropin-remove maxauthtries"));
  const sshConfig = await connector.getLinuxSshConfig(serverRecord, credentials);
  assert.equal(sshConfig.supported, true);
  assert.equal(sshConfig.effective.port, "22");
  assert.equal(sshConfig.effective.passwordauthentication, "yes");
  assert.equal(sshConfig.hostKeyFingerprints.length, 1);

  await assert.rejects(() => connector.getLinuxUserState(serverRecord, credentials, "Root"), /usuario/);
  await assert.rejects(() => connector.createLinuxUser(serverRecord, credentials, { userName: "operador_demo", shell: "/bin/bash; id", createHome: true }), /shell/);
  await assert.rejects(() => connector.getLinuxGroupState(serverRecord, credentials, "grupo;rm"), /grupo/);
  await assert.rejects(() => connector.getLinuxSshDirectiveState(serverRecord, credentials, "permitrootlogin; rm"), /directiva/);
});

test("SSH: servicios web validan configuración, recargan y gestionan sitios nginx", async () => {
  const commands = [];
  let siteEnabled = true;
  let configOk = true;
  const connector = new SshConnector(async (_server, _credentials, command) => {
    commands.push(command);
    if (command.startsWith("command -v ")) return command.includes("--value nginx") ? "loaded\n" : "";
    if (command.startsWith("systemctl is-active nginx ")) return "active\n";
    if (command.startsWith("nginx -v ")) return "nginx version: nginx/1.24.0\n";
    if (command.startsWith("if sudo -n /usr/local/sbin/infraops-web-config-helper test nginx ")) {
      return configOk
        ? "nginx: configuration file /etc/nginx/nginx.conf test is successful\n\n__INFRAOPS_TEST__=ok\n"
        : "nginx: [emerg] invalid directive\n\n__INFRAOPS_TEST__=failed\n";
    }
    if (command === "sudo -n /usr/local/sbin/infraops-service-helper reload nginx.service" || command === "sudo -n /usr/local/sbin/infraops-service-helper restart nginx.service") return "";
    if (command.startsWith("test -e /etc/nginx/sites-available/default ")) {
      return siteEnabled ? "available\nenabled\n" : "available\n";
    }
    if (command === "sudo -n /usr/local/sbin/infraops-nginx-site disable default") { siteEnabled = false; return ""; }
    if (command === "sudo -n /usr/local/sbin/infraops-nginx-site enable default") { siteEnabled = true; return ""; }
    if (command.startsWith("ls -1 /etc/nginx/sites-available ")) return "default\n";
    if (command.startsWith("ls -1 /etc/nginx/sites-enabled ")) return siteEnabled ? "default\n" : "";
    if (command.startsWith("ls -1 /etc/apache2/")) return "";
    if (command.startsWith("ls -1 /etc/httpd/conf.d-available ")) return "";
    if (command.startsWith("ls -1 /etc/httpd/conf.d ")) return "";
    throw new Error(`comando no esperado: ${command}`);
  });
  const serverRecord = { ...linuxServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const nginx = await connector.getLinuxWebServiceState(serverRecord, credentials, "nginx");
  assert.deepEqual(nginx, {
    service: "nginx", unit: "nginx", installed: true, active: true, version: "nginx version: nginx/1.24.0",
    configTestOk: true, configTestMessage: "nginx: configuration file /etc/nginx/nginx.conf test is successful",
  });
  const apache = await connector.getLinuxWebServiceState(serverRecord, credentials, "apache2");
  assert.equal(apache.installed, false);
  const reloaded = await connector.applyLinuxWebServiceAction(serverRecord, credentials, "nginx", "reload");
  assert.equal(reloaded.active, true);
  configOk = false;
  await assert.rejects(() => connector.applyLinuxWebServiceAction(serverRecord, credentials, "nginx", "reload"), /no es válida/);
  configOk = true;
  const siteState = await connector.getLinuxWebSiteState(serverRecord, credentials, "nginx", "default");
  assert.equal(siteState.available, true);
  assert.equal(siteState.enabled, true);
  const disabled = await connector.setLinuxWebSiteEnabled(serverRecord, credentials, "nginx", "default", false);
  assert.equal(disabled.enabled, false);
  const enabled = await connector.setLinuxWebSiteEnabled(serverRecord, credentials, "nginx", "default", true);
  assert.equal(enabled.enabled, true);
  const inventory = await connector.getLinuxWebInventory(serverRecord, credentials);
  assert.equal(inventory.supported, true);
  assert.equal(inventory.services.find((item) => item.service === "nginx")?.installed, true);
  assert.deepEqual(inventory.sites, [{ webServer: "nginx", siteName: "default", available: true, enabled: true }]);
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-service-helper reload nginx.service"));
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-nginx-site disable default"));
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-nginx-site enable default"));
  await assert.rejects(() => connector.getLinuxWebServiceState(serverRecord, credentials, "lighttpd"), /allowlist/);
  await assert.rejects(() => connector.getLinuxWebSiteState(serverRecord, credentials, "nginx", "../default"), /sitio/);
});

test("SSH: creación y eliminación de vhosts nginx usa helper root-owned con validación", async () => {
  const commands = [];
  let exists = false;
  const connector = new SshConnector(async (_server, _credentials, command) => {
    commands.push(command);
    if (command.startsWith("command -v ")) return command.includes("--value nginx") ? "loaded\n" : "";
    if (command.startsWith("systemctl is-active nginx")) return "active\n";
    if (command.startsWith("nginx -v ")) return "nginx version: nginx/1.28.3\n";
    if (command.startsWith("if sudo -n /usr/local/sbin/infraops-web-config-helper test nginx ")) return "nginx: test is successful\n\n__INFRAOPS_TEST__=ok\n";
    if (command.startsWith("test -e /etc/nginx/sites-available/demo ")) {
      return exists ? "available\nenabled\n" : "";
    }
    if (command === "sudo -n /usr/local/sbin/infraops-web-site create nginx demo 8081 _ /var/www/demo") { exists = true; return ""; }
    if (command === "sudo -n /usr/local/sbin/infraops-web-site remove nginx demo") { exists = false; return ""; }
    if (command === "sudo -n /usr/local/sbin/infraops-service-helper reload nginx.service") return "";
    throw new Error(`comando no esperado: ${command}`);
  });
  const serverRecord = { ...linuxServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const created = await connector.createLinuxWebSite(serverRecord, credentials, {
    webServer: "nginx", siteName: "demo", port: 8081, serverName: "_", documentRoot: "/var/www/demo",
  });
  assert.equal(created.available, true);
  assert.equal(created.enabled, true);
  const removed = await connector.removeLinuxWebSite(serverRecord, credentials, "nginx", "demo");
  assert.equal(removed.available, false);
  assert.equal(removed.enabled, false);
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-web-site create nginx demo 8081 _ /var/www/demo"));
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-web-site remove nginx demo"));
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-service-helper reload nginx.service"));
  await assert.rejects(() => connector.createLinuxWebSite(serverRecord, credentials, {
    webServer: "nginx", siteName: "demo", port: 70000, serverName: "_", documentRoot: "/var/www/demo",
  }), /puerto/);
  await assert.rejects(() => connector.createLinuxWebSite(serverRecord, credentials, {
    webServer: "apache2", siteName: "demo", port: 80, serverName: "_", documentRoot: "/var/www/demo",
  }), /no está instalado/);
});

test("SSH: authorized_keys y plantillas sudoers usan el helper root con llave en base64", async () => {
  const commands = [];
  let keyPresent = false;
  let templatePresent = false;
  const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@demo";
  const encoded = Buffer.from(key, "utf8").toString("base64");
  const connector = new SshConnector(async (_server, _credentials, command) => {
    commands.push(command);
    if (command.startsWith("getent passwd 'operador_demo'")) return "operador_demo:x:1001:1001::/home/operador_demo:/bin/bash\n";
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-access-helper user-status operador_demo")) return "operador_demo P 2026-01-01\n";
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-access-helper ssh-key state operador_demo ")) return keyPresent ? "present\n" : "absent\n";
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-access-helper ssh-key add operador_demo ")) { keyPresent = true; return ""; }
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-access-helper ssh-key remove operador_demo ")) { keyPresent = false; return ""; }
    if (command.startsWith("getent group 'equipo_demo'")) return "equipo_demo:x:1002:\n";
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-access-helper sudoers-template state service_status equipo_demo")) return templatePresent ? "present\n" : "absent\n";
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-access-helper sudoers-template apply service_status equipo_demo")) { templatePresent = true; return ""; }
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-access-helper sudoers-template remove service_status equipo_demo")) { templatePresent = false; return ""; }
    throw new Error(`comando no esperado: ${command}`);
  });
  const serverRecord = { ...linuxServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const initial = await connector.getLinuxAuthorizedKeyState(serverRecord, credentials, "operador_demo", key);
  assert.equal(initial.present, false);
  const added = await connector.setLinuxAuthorizedKey(serverRecord, credentials, "operador_demo", key, true);
  assert.equal(added.present, true);
  const removed = await connector.setLinuxAuthorizedKey(serverRecord, credentials, "operador_demo", key, false);
  assert.equal(removed.present, false);
  assert.ok(commands.some((command) => command === `sudo -n /usr/local/sbin/infraops-access-helper ssh-key add operador_demo '${encoded}'`));
  const templateInitial = await connector.getLinuxSudoersTemplateState(serverRecord, credentials, "service_status", "equipo_demo");
  assert.equal(templateInitial.present, false);
  const templateAdded = await connector.setLinuxSudoersTemplate(serverRecord, credentials, "service_status", "equipo_demo", true);
  assert.equal(templateAdded.present, true);
  const templateRemoved = await connector.setLinuxSudoersTemplate(serverRecord, credentials, "service_status", "equipo_demo", false);
  assert.equal(templateRemoved.present, false);
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-access-helper sudoers-template apply service_status equipo_demo"));
  await assert.rejects(() => connector.getLinuxAuthorizedKeyState(serverRecord, credentials, "operador_demo", "ssh-ed25519 bad\nkey"), /llave pública/);
  await assert.rejects(() => connector.getLinuxSudoersTemplateState(serverRecord, credentials, "all_access", "equipo_demo"), /plantilla/);
});

test("SSH: energía Linux usa helper root con acción, aviso y cancelación", async () => {
  const commands = [];
  let scheduled = false;
  const connector = new SshConnector(async (_server, _credentials, command) => {
    commands.push(command);
    if (command === "sudo -n /usr/local/sbin/infraops-power-helper state 2>/dev/null || true") {
      return scheduled ? "scheduled|restart|2026-12-29T20:00:00Z\n" : "none\n";
    }
    if (command === "sudo -n /usr/local/sbin/infraops-power-helper schedule restart 3600") { scheduled = true; return ""; }
    if (command === "sudo -n /usr/local/sbin/infraops-power-helper cancel") { scheduled = false; return ""; }
    throw new Error(`comando no esperado: ${command}`);
  });
  const serverRecord = { ...linuxServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };
  assert.deepEqual(await connector.getLinuxPowerState(serverRecord, credentials), { scheduled: false, action: null, scheduledAt: null });
  const applied = await connector.scheduleLinuxPower(serverRecord, credentials, "restart", 3600);
  assert.deepEqual(applied, { scheduled: true, action: "restart", scheduledAt: "2026-12-29T20:00:00Z" });
  const cancelled = await connector.cancelLinuxPower(serverRecord, credentials);
  assert.equal(cancelled.scheduled, false);
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-power-helper schedule restart 3600"));
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-power-helper cancel"));
  await assert.rejects(() => connector.scheduleLinuxPower(serverRecord, credentials, "restart", 5), /30 y 3600/);
  await assert.rejects(() => connector.scheduleLinuxPower(serverRecord, credentials, "reboot", 60), /no es válida/);
});

test("SSH: bootstrap versionado expone deriva, conflictos y rollback", async () => {
  const commands = [];
  const hash = "a".repeat(64);
  let applied = false;
  const connector = new SshConnector(async (_server, _credentials, command) => {
    commands.push(command);
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-bootstrap-helper state helpers fixture")) {
      if (applied) {
        return `1|1|none|${hash}|${hash}|/etc/sudoers.d/90-infraops-localhost_fixture|${hash}|bootstrap-fixture-20261231T000000Z-1|-\n`;
      }
      return `1|0|not_applied|${hash}|-|/etc/sudoers.d/90-infraops-localhost_fixture|-|-|/usr/local/sbin/infraops-service-helper\n`;
    }
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-bootstrap-helper apply helpers fixture")) {
      applied = true;
      return `applied|helpers|${hash}|bootstrap-fixture-20261231T000000Z-1\n`;
    }
    if (command.startsWith("sudo -n /usr/local/sbin/infraops-bootstrap-helper rollback helpers fixture")) {
      return "noop\n";
    }
    throw new Error(`comando no esperado: ${command}`);
  });
  const serverRecord = { ...linuxServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const pending = await connector.getLinuxBootstrapState(serverRecord, credentials, "helpers", "fixture");
  assert.equal(pending.available, true);
  assert.equal(pending.applied, false);
  assert.equal(pending.drift, "not_applied");
  assert.equal(pending.bundleHash, hash);
  assert.deepEqual(pending.conflicts, ["/usr/local/sbin/infraops-service-helper"]);
  const appliedState = await connector.applyLinuxBootstrapProfile(serverRecord, credentials, "helpers", "fixture");
  assert.equal(appliedState.applied, true);
  assert.equal(appliedState.drift, "none");
  assert.equal(appliedState.backupId, "bootstrap-fixture-20261231T000000Z-1");
  await connector.rollbackLinuxBootstrapProfile(serverRecord, credentials, "helpers", "fixture", pending.backupId);
  assert.ok(commands.includes("sudo -n /usr/local/sbin/infraops-bootstrap-helper rollback helpers fixture -"));

  const legacyConnector = new SshConnector(async () => "1|1|" + hash + "\n");
  const legacy = await legacyConnector.getLinuxBootstrapState(serverRecord, credentials, "helpers", "fixture");
  assert.equal(legacy.applied, true);
  assert.equal(legacy.bundleHash, hash);
  assert.equal(legacy.drift, "none");
});
