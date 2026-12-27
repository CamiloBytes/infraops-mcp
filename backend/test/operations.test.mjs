import assert from "node:assert/strict";
import { test } from "node:test";
import {
  journalPriority,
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
  normalizeScheduledTasks,
  normalizeTextFile,
  normalizeTimeSync,
  parseConnections,
  parseFirewallRules,
  parseFolderUsage,
  parseLogSearch,
  parseLogSources,
  parsePackages,
  parsePendingUpdates,
  parsePermissions,
  parseRebootStatus,
  parseScheduledTasks,
  parseShares,
  parseTimeSync,
  shellQuote,
  validateLogFilters,
  validateSearchLimits,
  validateSearchPattern,
  windowsLevel,
} from "../dist/connectors/operations-parsers.js";

test("parsers de logs y archivos: entradas válidas, límites y escape de shell", () => {
  assert.equal(shellQuote("/srv/demo's"), "'/srv/demo'\\''s'");
  assert.throws(() => validateLogFilters("fatal", undefined), /nivel de log/);
  assert.throws(() => validateLogFilters(undefined, "ayer"), /ISO 8601/);
  assert.doesNotThrow(() => validateLogFilters("warning", "2026-12-26T10:00:00Z"));
  assert.equal(journalPriority("error"), "3");
  assert.equal(windowsLevel("warning"), 3);
  assert.throws(() => validateSearchPattern(""), /patrón/);
  assert.throws(() => validateSearchPattern("x".repeat(101)), /patrón/);
  assert.throws(() => validateSearchLimits(0, 10), /líneas/);
  assert.throws(() => validateSearchLimits(100, 101), /coincidencias/);

  assert.deepEqual(parseLogSearch("4:error uno\n9:error dos\n", "unit:nginx", "error", 1), {
    source: "unit:nginx",
    pattern: "error",
    matches: [{ line: 4, text: "error uno" }],
    truncated: true,
  });
  assert.deepEqual(normalizeLogSearch({ source: "eventlog:System", matches: [{ line: 2, text: "fallo" }] }, "eventlog:System", "fallo", 5), {
    source: "eventlog:System",
    pattern: "fallo",
    matches: [{ line: 2, text: "fallo" }],
    truncated: false,
  });
  assert.deepEqual(parseLogSources("--INFRAOPS-FILES--\n/var/log/syslog\n--INFRAOPS-UNITS--\nnginx.service\nsshd.service\n"), {
    files: ["/var/log/syslog"],
    units: ["nginx.service", "sshd.service"],
    eventLogs: [],
  });
  assert.deepEqual(normalizeLogSources({ files: ["/a"], units: "u.service", eventLogs: ["System"] }), {
    files: ["/a"],
    units: ["u.service"],
    eventLogs: ["System"],
  });

  assert.deepEqual(normalizeDirectoryListing({ entries: [
    { name: "app", type: "directory", size: 0, modifiedAt: "2026-12-26T00:00:00.000Z" },
    { name: "config.yaml", type: "file", size: 12, modifiedAt: "2026-12-26T00:00:00.000Z" },
  ], truncated: false }, "/srv/demo", 1), {
    path: "/srv/demo",
    entries: [{ name: "app", type: "directory", size: 0, modifiedAt: "2026-12-26T00:00:00.000Z" }],
    truncated: true,
  });
  assert.deepEqual(normalizeTextFile({ content: "hola", size: 4 }, "/srv/demo/a.txt", 10), {
    path: "/srv/demo/a.txt", size: 4, content: "hola", truncated: false,
  });
  const search = normalizeFileSearch({ entries: [
    { path: "/srv/demo/app.conf", name: "app.conf", type: "file", size: 12, modifiedAt: "2026-12-26T00:00:00.000Z" },
    { path: "/srv/demo/other.txt", name: "other.txt", type: "file", size: 5, modifiedAt: "2026-12-26T00:00:00.000Z" },
  ] }, "/srv/demo", "CONF", 10);
  assert.equal(search.matches.length, 1);
  assert.equal(search.scanned, 2);
  assert.deepEqual(parseFolderUsage("2048\t/srv/demo\n", "/srv/demo"), { path: "/srv/demo", bytes: 2 * 1024 * 1024, humanSize: "2.0 MiB" });
  assert.deepEqual(normalizeFolderUsage({ bytes: 1536 }, "/srv/demo"), { path: "/srv/demo", bytes: 1536, humanSize: "1.5 KiB" });
  assert.deepEqual(parsePermissions("root\twww-data\t750\n--INFRAOPS-ACL--\n# file: /srv/demo\nuser::rwx\ngroup::r-x\n", "/srv/demo"), {
    path: "/srv/demo", owner: "root", group: "www-data", mode: "750", acl: ["user::rwx", "group::r-x"],
  });
  const shares = parseShares("[global]\nworkgroup = WORKGROUP\n[demo]\npath = /srv/demo\ncomment = Demo\nread only = yes\nvalid users = @devs\n");
  assert.deepEqual(shares, [{ name: "demo", path: "/srv/demo", description: "Demo", permissions: ["read only=yes", "valid users=@devs"] }]);
});

test("parsers de inventario: paquetes, firewall, tareas, red, tiempo y certificados", () => {
  const packages = parsePackages("nginx|1.24.0\nopenssl|3.0.1\n", "ng", 10);
  assert.deepEqual(packages, [{ name: "nginx", version: "1.24.0" }]);
  assert.deepEqual(normalizePackages([{ name: "OpenSSL", version: "3.0.1" }, { name: "nginx", version: "1.24" }], "ssl", 10), [{ name: "OpenSSL", version: "3.0.1" }]);
  assert.deepEqual(parsePendingUpdates("openssl|3.0.1|3.0.2\n"), [{ name: "openssl", currentVersion: "3.0.1", availableVersion: "3.0.2" }]);
  assert.deepEqual(normalizePendingUpdates({ name: "curl", currentVersion: null, availableVersion: "8.0" }), [{ name: "curl", currentVersion: null, availableVersion: "8.0" }]);
  const rules = parseFirewallRules("80/tcp ALLOW Anywhere\n22/tcp DENY 10.0.0.0/8\n", 10);
  assert.equal(rules[0].action, "ALLOW");
  assert.equal(rules[1].action, "DENY");
  assert.equal(normalizeFirewallRules([{ name: "Regla", action: "Block", details: "detalle" }], 10)[0].action, "Block");
  const tasks = parseScheduledTasks("--INFRAOPS-CRON--\n0 3 * * * /usr/local/bin/backup\n--INFRAOPS-TIMERS--\nMon 2026-12-28 00:00:00 UTC 2d left Mon 2026-12-28 00:00:00 UTC nginx.timer nginx.service\n", 10);
  assert.equal(tasks[0].source, "cron");
  assert.equal(tasks[1].name, "nginx.timer");
  assert.equal(normalizeScheduledTasks([{ name: "Backup", schedule: "Daily", nextRun: "2026-12-28T00:00:00.000Z", state: "Ready", source: "TaskScheduler" }], 10)[0].schedule, "Daily");
  assert.deepEqual(parseRebootStatus("required\nlinux-image\n"), { required: true, reasons: ["required", "linux-image"] });
  assert.deepEqual(parseRebootStatus(""), { required: false, reasons: [] });
  assert.deepEqual(parseTimeSync("NTPSynchronized=yes\nNTP=yes\nTimezone=UTC\n"), { synchronized: true, configured: true, timezone: "UTC", detail: null });
  assert.deepEqual(normalizeTimeSync({ synchronized: false, configured: true, timezone: "Europe/Madrid", detail: "source" }), {
    synchronized: false, configured: true, timezone: "Europe/Madrid", detail: "source",
  });
  const connections = parseConnections('ESTAB 0 0 10.0.0.5:22 10.0.0.10:51000 users:(("sshd",pid=900,fd=3))\n', 10);
  assert.deepEqual(connections, [{
    protocol: "tcp", localAddress: "10.0.0.5", localPort: 22, remoteAddress: "10.0.0.10", remotePort: 51000,
    state: "ESTAB", process: "sshd", pid: 900,
  }]);
  assert.equal(normalizeConnections({ protocol: "tcp", localAddress: "::", localPort: 443, remoteAddress: null, remotePort: null, state: "Listen", process: "node", pid: 5 }, 10)[0].localPort, 443);
  assert.deepEqual(normalizeCertificates({ subject: "CN=demo", issuer: "CN=ca", validFrom: "2026-01-01T00:00:00.000Z", validTo: "2026-12-31T00:00:00.000Z", daysRemaining: 5, source: "LocalMachine\\My", serialNumber: "AA" }), [
    { subject: "CN=demo", issuer: "CN=ca", validFrom: "2026-01-01T00:00:00.000Z", validTo: "2026-12-31T00:00:00.000Z", daysRemaining: 5, source: "LocalMachine\\My", serialNumber: "AA" },
  ]);
});
