import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";

Object.assign(process.env, {
  NODE_ENV: "test",
  PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
});

const { InfrastructureService } = await import("../dist/services/infrastructure-service.js");
const { WinRmConnector } = await import("../dist/connectors/winrm-connector.js");
const { SshConnector } = await import("../dist/connectors/ssh-connector.js");
const { encryptSecret } = await import("../dist/crypto.js");

function makeServer(connector, host) {
  return {
    id: randomUUID(),
    name: `Server ${host}`,
    host,
    os: connector === "winrm" ? "windows" : "linux",
    connector,
    port: connector === "winrm" ? 5986 : 22,
    location: "on_premise",
    tags: [],
    fileRoots: [],
    credentialConfigured: true,
    credentialCiphertext: encryptSecret(JSON.stringify({ username: "fixture", password: "fixture-secret" })),
    createdAt: new Date(0).toISOString(),
  };
}

test("inventario Windows: roles/features y volúmenes/BitLocker usan capability declarada, auditan y normalizan", async () => {
  const windows = makeServer("winrm", "windows.inventory.test");
  const linux = makeServer("ssh", "linux.inventory.test");
  const modes = [];
  const audits = [];
  const winrm = new WinRmConnector(async (_server, _credentials, mode) => {
    modes.push(mode);
    if (mode === "windowsFeatures") {
      return {
        supported: true,
        source: "windows_feature",
        features: [{ name: "Web-Server", displayName: "Web Server (IIS)", state: "Installed" }],
      };
    }
    if (mode === "windowsVolumes") {
      return {
        supported: true,
        bitLockerAvailable: true,
        volumes: [{
          driveLetter: "c:",
          label: "System",
          fileSystem: "NTFS",
          healthStatus: "Healthy",
          sizeBytes: 100_000,
          freeBytes: 40_000,
          bitLockerStatus: "FullyDecrypted",
          bitLockerProtectionStatus: "Off",
          encryptedPercent: 0,
        }],
      };
    }
    if (mode === "windowsHotfixes") {
      return {
        supported: true,
        hotfixes: [{ hotfixId: "KB5031234", description: "Security Update", caption: "http://support.microsoft.com/?kbid=5031234", installedBy: "NT AUTHORITY\\SYSTEM", installedOn: "2026-12-01T10:00:00.000Z" }],
      };
    }
    if (mode === "windowsFirewallPolicy") {
      return {
        supported: true,
        profiles: [{
          name: "Domain",
          enabled: true,
          defaultInboundAction: "Block",
          defaultOutboundAction: "Allow",
          logBlocked: true,
          logAllowed: false,
          logFileName: "%systemroot%\\system32\\LogFiles\\Firewall\\pfirewall.log",
          logMaxSizeKilobytes: 4096,
        }],
        rules: [{
          name: "{guid}",
          displayName: "WinRM HTTPS",
          enabled: true,
          direction: "Inbound",
          action: "Allow",
          profile: "Any",
          description: "Permite WinRM",
        }],
        truncated: false,
      };
    }
    if (mode === "windowsVss") {
      return {
        supported: true,
        vssAvailable: true,
        shadowCopies: [{
          id: "{shadow-1}",
          volume: "\\\\?\\Volume{1}\\",
          deviceObject: "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1",
          installedAt: "2026-12-27T01:00:00.000Z",
        }],
        shadowStorage: [{
          volume: "\\\\?\\Volume{1}\\",
          diffVolume: "\\\\?\\Volume{2}\\",
          usedBytes: 1024,
          allocatedBytes: 2048,
          maxBytes: 4096,
        }],
      };
    }
    if (mode === "windowsCertificates") {
      return {
        supported: true,
        certificates: [{
          store: "LocalMachine\\My",
          thumbprint: "A".repeat(40),
          subject: "CN=windows.inventory.test",
          issuer: "CN=Test CA",
          serialNumber: "01",
          notBefore: "2026-01-01T00:00:00.000Z",
          notAfter: "2027-01-01T00:00:00.000Z",
          daysRemaining: 370,
          hasPrivateKey: true,
          friendlyName: "Web TLS",
        }],
      };
    }
    if (mode === "windowsDisks") {
      return {
        supported: true,
        smartAvailable: true,
        disks: [{
          number: 0,
          friendlyName: "Virtual Disk",
          serialNumber: "SN-001",
          mediaType: "SSD",
          busType: "SATA",
          sizeBytes: 100_000,
          healthStatus: "Healthy",
          operationalStatus: "OK",
          usage: "Auto-Select",
          firmwareVersion: "1.0",
          temperatureCelsius: 35,
          wearPercent: 4,
          powerOnHours: 1234,
          readErrorsTotal: 0,
          writeErrorsTotal: 2,
        }],
      };
    }
    if (mode === "windowsDiskQuotas") {
      return {
        supported: true,
        quotasAvailable: true,
        quotas: [{
          volume: "C:",
          user: "SERVER\\operador",
          usedBytes: 4096,
          limitBytes: 8192,
          warningLimitBytes: 6144,
          status: "2",
        }],
      };
    }
    if (mode === "windowsUpdateCompliance") {
      return {
        supported: true,
        pending: [{
          kb: "KB5031234",
          title: "Actualización de seguridad",
          categories: ["Security Updates"],
          categoryIds: ["0fa1201d-4330-4fa8-8ae9-b877473b6441"],
          severity: "Critical",
          severityKey: "critical",
          requiresReboot: true,
          isDownloaded: false,
          eulaAccepted: true,
          sizeBytes: 1024,
        }],
        history: [{ title: "Actualización previa", date: "2026-12-20T10:00:00.000Z", operation: "1", resultCode: "2", kb: "KB5030000" }],
        rebootRequired: true,
        truncated: false,
        lastSearchAt: "2026-12-27T10:00:00.000Z",
      };
    }
    if (mode === "windowsLocalUsers") {
      return {
        supported: true,
        users: [{
          name: "operador",
          sid: "S-1-5-21-1000",
          enabled: true,
          description: "Operador local",
          lastLogon: "2026-12-27T09:00:00.000Z",
          passwordExpires: null,
        }],
        groups: [{
          name: "Administradores",
          sid: "S-1-5-32-544",
          description: "Grupo de administradores",
          members: ["SERVER\\Administrator"],
        }],
      };
    }
    if (mode === "windowsNetworkProfiles") {
      return {
        supported: true,
        profiles: [{
          interfaceIndex: 1,
          name: "Ethernet",
          interfaceAlias: "Ethernet0",
          networkCategory: "domain",
          ipv4Connectivity: "Internet",
          ipv6Connectivity: "NoTraffic",
        }],
      };
    }
    if (mode === "windowsSessions") {
      return {
        supported: true,
        sessions: [{
          logonId: "12345",
          username: "administrator",
          domain: "CORP",
          logonType: 10,
          sessionKind: "rdp",
          startTime: "2026-12-27T08:30:00.000Z",
        }],
      };
    }
    throw new Error(`modo no esperado: ${mode}`);
  });
  const repository = {
    async getServer(id) { return [windows, linux].find((server) => server.id === id) ?? null; },
    async addAudit(actorId, eventType, targetType, targetId, details) {
      audits.push({ actorId, eventType, targetType, targetId, details });
    },
  };
  const service = new InfrastructureService(repository, { winrm, ssh: new SshConnector(async () => "") });
  const admin = { id: randomUUID(), email: "admin@inventory.test", displayName: "Admin", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };

  const features = await service.windowsFeatures(admin, windows.id);
  assert.deepEqual(features, {
    supported: true,
    source: "windows_feature",
    features: [{ name: "Web-Server", displayName: "Web Server (IIS)", state: "Installed" }],
  });
  const volumes = await service.windowsVolumes(admin, windows.id);
  assert.equal(volumes.supported, true);
  assert.equal(volumes.bitLockerAvailable, true);
  assert.deepEqual(volumes.volumes, [{
    driveLetter: "C",
    label: "System",
    fileSystem: "NTFS",
    healthStatus: "Healthy",
    sizeBytes: 100_000,
    freeBytes: 40_000,
    usedPercent: 60,
    bitLockerStatus: "FullyDecrypted",
    bitLockerProtectionStatus: "Off",
    encryptedPercent: 0,
  }]);
  const hotfixes = await service.windowsHotfixes(admin, windows.id);
  assert.deepEqual(hotfixes, {
    supported: true,
    hotfixes: [{ hotfixId: "KB5031234", description: "Security Update", caption: "http://support.microsoft.com/?kbid=5031234", installedBy: "NT AUTHORITY\\SYSTEM", installedOn: "2026-12-01T10:00:00.000Z" }],
  });
  const policy = await service.windowsFirewallPolicy(admin, windows.id);
  assert.equal(policy.supported, true);
  assert.equal(policy.truncated, false);
  assert.deepEqual(policy.profiles, [{
    name: "Domain",
    enabled: true,
    defaultInboundAction: "Block",
    defaultOutboundAction: "Allow",
    logBlocked: true,
    logAllowed: false,
    logFileName: "%systemroot%\\system32\\LogFiles\\Firewall\\pfirewall.log",
    logMaxSizeKilobytes: 4096,
  }]);
  assert.deepEqual(policy.rules, [{
    name: "{guid}",
    displayName: "WinRM HTTPS",
    enabled: true,
    direction: "Inbound",
    action: "Allow",
    profile: "Any",
    description: "Permite WinRM",
  }]);
  const vss = await service.windowsVss(admin, windows.id);
  assert.deepEqual(vss, {
    supported: true,
    vssAvailable: true,
    shadowCopies: [{
      id: "{shadow-1}",
      volume: "\\\\?\\Volume{1}\\",
      deviceObject: "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1",
      installedAt: "2026-12-27T01:00:00.000Z",
    }],
    shadowStorage: [{
      volume: "\\\\?\\Volume{1}\\",
      diffVolume: "\\\\?\\Volume{2}\\",
      usedBytes: 1024,
      allocatedBytes: 2048,
      maxBytes: 4096,
    }],
  });
  const sessions = await service.windowsSessions(admin, windows.id);
  assert.deepEqual(sessions, {
    supported: true,
    sessions: [{
      logonId: "12345",
      username: "administrator",
      domain: "CORP",
      logonType: 10,
      sessionKind: "rdp",
      startTime: "2026-12-27T08:30:00.000Z",
    }],
  });
  const networkProfiles = await service.windowsNetworkProfiles(admin, windows.id);
  assert.deepEqual(networkProfiles, {
    supported: true,
    profiles: [{
      interfaceIndex: 1,
      name: "Ethernet",
      interfaceAlias: "Ethernet0",
      networkCategory: "domain",
      ipv4Connectivity: "Internet",
      ipv6Connectivity: "NoTraffic",
    }],
  });
  const localUsers = await service.windowsLocalUsers(admin, windows.id);
  assert.deepEqual(localUsers, {
    supported: true,
    users: [{
      name: "operador",
      sid: "S-1-5-21-1000",
      enabled: true,
      description: "Operador local",
      lastLogon: "2026-12-27T09:00:00.000Z",
      passwordExpires: null,
    }],
    groups: [{
      name: "Administradores",
      sid: "S-1-5-32-544",
      description: "Grupo de administradores",
      members: ["SERVER\\Administrator"],
    }],
  });
  const updateCompliance = await service.windowsUpdateCompliance(admin, windows.id);
  assert.deepEqual(updateCompliance, {
    supported: true,
    pending: [{
      kb: "KB5031234",
      title: "Actualización de seguridad",
      categories: ["Security Updates"],
      categoryIds: ["0fa1201d-4330-4fa8-8ae9-b877473b6441"],
      severity: "Critical",
      severityKey: "critical",
      requiresReboot: true,
      isDownloaded: false,
      eulaAccepted: true,
      sizeBytes: 1024,
    }],
    history: [{ title: "Actualización previa", date: "2026-12-20T10:00:00.000Z", operation: "1", resultCode: "2", kb: "KB5030000" }],
    rebootRequired: true,
    truncated: false,
    lastSearchAt: "2026-12-27T10:00:00.000Z",
  });
  const disks = await service.windowsDisks(admin, windows.id);
  assert.deepEqual(disks, {
    supported: true,
    smartAvailable: true,
    disks: [{
      number: 0,
      friendlyName: "Virtual Disk",
      serialNumber: "SN-001",
      mediaType: "SSD",
      busType: "SATA",
      sizeBytes: 100_000,
      healthStatus: "Healthy",
      operationalStatus: "OK",
      usage: "Auto-Select",
      firmwareVersion: "1.0",
      temperatureCelsius: 35,
      wearPercent: 4,
      powerOnHours: 1234,
      readErrorsTotal: 0,
      writeErrorsTotal: 2,
    }],
  });
  const diskQuotas = await service.windowsDiskQuotas(admin, windows.id);
  assert.deepEqual(diskQuotas, {
    supported: true,
    quotasAvailable: true,
    quotas: [{
      volume: "C:",
      user: "SERVER\\operador",
      usedBytes: 4096,
      limitBytes: 8192,
      warningLimitBytes: 6144,
      status: "2",
    }],
  });
  const certificates = await service.windowsCertificates(admin, windows.id);
  assert.deepEqual(certificates, {
    supported: true,
    certificates: [{
      store: "LocalMachine\\My",
      thumbprint: "A".repeat(40),
      subject: "CN=windows.inventory.test",
      issuer: "CN=Test CA",
      serialNumber: "01",
      notBefore: "2026-01-01T00:00:00.000Z",
      notAfter: "2027-01-01T00:00:00.000Z",
      daysRemaining: 370,
      hasPrivateKey: true,
      friendlyName: "Web TLS",
    }],
  });
  assert.deepEqual(modes, ["windowsFeatures", "windowsVolumes", "windowsHotfixes", "windowsFirewallPolicy", "windowsVss", "windowsSessions", "windowsNetworkProfiles", "windowsLocalUsers", "windowsUpdateCompliance", "windowsDisks", "windowsDiskQuotas", "windowsCertificates"]);

  const featureAudit = audits.find((event) => event.details.operation === "windows.features");
  assert.equal(featureAudit.eventType, "server.inventory.operation");
  assert.equal(featureAudit.targetId, windows.id);
  assert.equal(featureAudit.details.connector, "winrm");
  const volumeAudit = audits.find((event) => event.details.operation === "windows.volumes");
  assert.equal(volumeAudit.eventType, "server.inventory.operation");
  assert.equal(volumeAudit.details.connector, "winrm");
  const hotfixAudit = audits.find((event) => event.details.operation === "windows.hotfixes");
  assert.equal(hotfixAudit.eventType, "server.inventory.operation");
  assert.equal(hotfixAudit.details.connector, "winrm");
  const policyAudit = audits.find((event) => event.details.operation === "windows.firewall_policy");
  assert.equal(policyAudit.eventType, "server.inventory.operation");
  assert.equal(policyAudit.details.connector, "winrm");
  const vssAudit = audits.find((event) => event.details.operation === "windows.vss");
  assert.equal(vssAudit.eventType, "server.inventory.operation");
  assert.equal(vssAudit.details.connector, "winrm");
  const sessionsAudit = audits.find((event) => event.details.operation === "windows.sessions");
  assert.equal(sessionsAudit.eventType, "server.inventory.operation");
  assert.equal(sessionsAudit.details.connector, "winrm");
  const networkProfilesAudit = audits.find((event) => event.details.operation === "windows.network_profiles");
  assert.equal(networkProfilesAudit.eventType, "server.inventory.operation");
  assert.equal(networkProfilesAudit.details.connector, "winrm");
  const localUsersAudit = audits.find((event) => event.details.operation === "windows.local_users");
  assert.equal(localUsersAudit.eventType, "server.inventory.operation");
  assert.equal(localUsersAudit.details.connector, "winrm");
  const updateComplianceAudit = audits.find((event) => event.details.operation === "windows.update_compliance");
  assert.equal(updateComplianceAudit.eventType, "server.inventory.operation");
  assert.equal(updateComplianceAudit.details.connector, "winrm");
  const disksAudit = audits.find((event) => event.details.operation === "windows.disks");
  assert.equal(disksAudit.eventType, "server.inventory.operation");
  assert.equal(disksAudit.details.connector, "winrm");
  const diskQuotasAudit = audits.find((event) => event.details.operation === "windows.disk_quotas");
  assert.equal(diskQuotasAudit.eventType, "server.inventory.operation");
  assert.equal(diskQuotasAudit.details.connector, "winrm");
  const certificatesAudit = audits.find((event) => event.details.operation === "windows.certificates");
  assert.equal(certificatesAudit.eventType, "server.inventory.operation");
  assert.equal(certificatesAudit.details.connector, "winrm");

  assert.deepEqual(await service.windowsFeatures(admin, linux.id), { supported: false, source: null, features: [] });
  assert.deepEqual(await service.windowsVolumes(admin, linux.id), { supported: false, bitLockerAvailable: false, volumes: [] });
  assert.deepEqual(await service.windowsHotfixes(admin, linux.id), { supported: false, hotfixes: [] });
  assert.deepEqual(await service.windowsFirewallPolicy(admin, linux.id), { supported: false, profiles: [], rules: [], truncated: false });
  assert.deepEqual(await service.windowsVss(admin, linux.id), { supported: false, vssAvailable: false, shadowCopies: [], shadowStorage: [] });
  assert.deepEqual(await service.windowsSessions(admin, linux.id), { supported: false, sessions: [] });
  assert.deepEqual(await service.windowsNetworkProfiles(admin, linux.id), { supported: false, profiles: [] });
  assert.deepEqual(await service.windowsLocalUsers(admin, linux.id), { supported: false, users: [], groups: [] });
  assert.deepEqual(await service.windowsUpdateCompliance(admin, linux.id), { supported: false, pending: [], history: [], rebootRequired: false, truncated: false, lastSearchAt: null });
  assert.deepEqual(await service.windowsDisks(admin, linux.id), { supported: false, smartAvailable: false, disks: [] });
  assert.deepEqual(await service.windowsDiskQuotas(admin, linux.id), { supported: false, quotasAvailable: false, quotas: [] });
  assert.deepEqual(await service.windowsCertificates(admin, linux.id), { supported: false, certificates: [] });
  assert.ok(audits.some((event) => event.details.operation === "windows.volumes" && event.details.connector === "ssh"));
  assert.ok(audits.some((event) => event.details.operation === "windows.hotfixes" && event.details.connector === "ssh"));
  assert.ok(audits.some((event) => event.details.operation === "windows.firewall_policy" && event.details.connector === "ssh"));
  assert.ok(audits.some((event) => event.details.operation === "windows.vss" && event.details.connector === "ssh"));
  assert.ok(audits.some((event) => event.details.operation === "windows.sessions" && event.details.connector === "ssh"));
  assert.ok(audits.some((event) => event.details.operation === "windows.network_profiles" && event.details.connector === "ssh"));
  assert.ok(audits.some((event) => event.details.operation === "windows.local_users" && event.details.connector === "ssh"));
  assert.ok(audits.some((event) => event.details.operation === "windows.update_compliance" && event.details.connector === "ssh"));
  assert.ok(audits.some((event) => event.details.operation === "windows.disks" && event.details.connector === "ssh"));
  assert.ok(audits.some((event) => event.details.operation === "windows.disk_quotas" && event.details.connector === "ssh"));
  assert.ok(audits.some((event) => event.details.operation === "windows.certificates" && event.details.connector === "ssh"));
  assert.doesNotMatch(JSON.stringify(audits), /fixture-secret/);
});
