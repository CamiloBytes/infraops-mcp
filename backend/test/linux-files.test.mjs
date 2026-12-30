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

const {
  parseLinuxFileAclState,
  parseLinuxQuotaInventory,
  parseLinuxQuotaState,
  parseLinuxSharesInventory,
  parseLinuxNfsExportState,
  parseLinuxSambaShareState,
  LINUX_FS_HELPER,
} = await import("../dist/connectors/linux-fs.js");
const { SshConnector } = await import("../dist/connectors/ssh-connector.js");

test("archivos Linux: parser de ACL, cuotas, shares, NFS y Samba", () => {
  const acl = parseLinuxFileAclState([
    "AVAILABLE=1", "EXISTS=1", "ACL_BEGIN",
    "# file: /var/www/html/demo.txt", "# owner: root", "user::rw-", "user:www-data:r-x", "group::r--", "mask::r-x", "other::r--", "ACL_END",
  ].join("\n"));
  assert.equal(acl.available, true);
  assert.equal(acl.exists, true);
  assert.deepEqual(acl.entries, [{ type: "user", name: "www-data", permissions: "r-x" }]);
  assert.ok(acl.rawBase64.length > 0);
  assert.equal(parseLinuxFileAclState("AVAILABLE=0\nEXISTS=0").available, false);

  const quotas = parseLinuxQuotaInventory([
    "QUOTA_AVAILABLE=1", "FILESYSTEM=/|rw,usrquota,grpquota",
    "USER_QUOTA=/|operador_demo|100|1024|2048", "GROUP_QUOTA=/|equipo_demo|200|0|4096",
  ].join("\n"));
  assert.equal(quotas.supported, true);
  assert.deepEqual(quotas.filesystems, [{ mountpoint: "/", options: "rw,usrquota,grpquota" }]);
  assert.deepEqual(quotas.users, [{ filesystem: "/", name: "operador_demo", usedKb: 100, softKb: 1024, hardKb: 2048 }]);
  assert.equal(quotas.groups[0]?.hardKb, 4096);
  assert.deepEqual(parseLinuxQuotaState("1|1|100|1024|2048", "user", "operador_demo", "/"), {
    available: true, exists: true, filesystem: "/", targetType: "user", name: "operador_demo", usedKb: 100, softKb: 1024, hardKb: 2048,
  });

  const shares = parseLinuxSharesInventory([
    "SAMBA_AVAILABLE=1", "SAMBA_ACTIVE=1", "NFS_AVAILABLE=1",
    "NFS_EXPORT=datos|/srv/datos|192.168.243.0/24|rw,sync,no_subtree_check",
  ].join("\n"));
  assert.equal(shares.samba.available, true);
  assert.equal(shares.samba.active, true);
  assert.deepEqual(shares.nfs.exports, [{ name: "datos", path: "/srv/datos", clients: "192.168.243.0/24", options: "rw,sync,no_subtree_check" }]);

  const line = "/srv/datos 192.168.243.0/24(rw,sync,no_subtree_check)";
  const nfs = parseLinuxNfsExportState(`1|1|${Buffer.from(line).toString("base64")}|${line}`, "datos");
  assert.equal(nfs.available, true);
  assert.equal(nfs.present, true);
  assert.equal(nfs.path, "/srv/datos");
  assert.equal(nfs.clients, "192.168.243.0/24");
  assert.equal(nfs.options, "rw,sync,no_subtree_check");
  assert.equal(parseLinuxNfsExportState("0|0||", "datos").available, false);

  const samba = parseLinuxSambaShareState(`1|1|${Buffer.from("/var/www/html").toString("base64")}|1`, "docs");
  assert.deepEqual(samba, { available: true, name: "docs", present: true, path: "/var/www/html", readOnly: true });
  assert.equal(parseLinuxSambaShareState("0|0||", "docs").available, false);
});

test("SSH: archivos Linux invocan al helper con rutas y parámetros validados", async () => {
  const commands = [];
  const acl = [{ type: "user", name: "www-data", permissions: "r-x" }];
  const connector = new SshConnector(async (_server, _credentials, command) => {
    commands.push(command);
    if (command === `sudo -n ${LINUX_FS_HELPER} acl-state '/var/www' '/var/www/html/demo.txt' 2>/dev/null || true`) {
      return `AVAILABLE=1\nEXISTS=1\nACL_BEGIN\n# file: /var/www/html/demo.txt\nuser:www-data:r-x\nACL_END\n`;
    }
    if (command.startsWith(`sudo -n ${LINUX_FS_HELPER} acl-set '/var/www' '/var/www/html/demo.txt' `)) return "";
    if (command.startsWith(`sudo -n ${LINUX_FS_HELPER} acl-restore '/var/www' '/var/www/html/demo.txt' `)) return "";
    if (command === `sudo -n ${LINUX_FS_HELPER} acl-remove '/var/www' '/var/www/html/demo.txt' 'u:www-data'`) return "";
    if (command === `sudo -n ${LINUX_FS_HELPER} quota-state user operador_demo '/' 2>/dev/null || true`) return "1|1|100|1024|2048\n";
    if (command === `sudo -n ${LINUX_FS_HELPER} quota-set user operador_demo '/' 1024 2048`) return "";
    if (command === `sudo -n ${LINUX_FS_HELPER} nfs-state datos 2>/dev/null || true`) return "1|1|L3Nydi9kYXRvcw==|/srv/datos 192.168.243.0/24(rw,sync)\n";
    if (command.startsWith(`sudo -n ${LINUX_FS_HELPER} nfs-set datos `)) return "";
    if (command === `sudo -n ${LINUX_FS_HELPER} samba-state docs 2>/dev/null || true`) return `1|1|${Buffer.from("/var/www/html").toString("base64")}|1\n`;
    if (command.startsWith(`sudo -n ${LINUX_FS_HELPER} samba-set docs `)) return "";
    if (command.includes("shares-inventory")) return "SAMBA_AVAILABLE=0\nSAMBA_ACTIVE=0\nNFS_AVAILABLE=0\n";
    if (command.includes("quota-inventory")) return "QUOTA_AVAILABLE=0\n";
    throw new Error(`comando no esperado: ${command}`);
  });
  const serverRecord = { id: randomUUID(), connector: "ssh", host: "fixture.example.test", port: 22, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const state = await connector.getLinuxFileAclState(serverRecord, credentials, "/var/www", "/var/www/html/demo.txt");
  assert.deepEqual(state.entries, acl);
  const applied = await connector.setLinuxFileAcl(serverRecord, credentials, "/var/www", "/var/www/html/demo.txt", acl);
  assert.equal(applied.entries[0]?.name, "www-data");
  await connector.restoreLinuxFileAcl(serverRecord, credentials, "/var/www", "/var/www/html/demo.txt", state.rawBase64);
  await connector.removeLinuxFileAcl(serverRecord, credentials, "/var/www", "/var/www/html/demo.txt", [{ type: "user", name: "www-data" }]);
  assert.deepEqual(await connector.getLinuxQuotaState(serverRecord, credentials, "user", "operador_demo", "/"), {
    available: true, exists: true, filesystem: "/", targetType: "user", name: "operador_demo", usedKb: 100, softKb: 1024, hardKb: 2048,
  });
  assert.equal((await connector.setLinuxQuota(serverRecord, credentials, "user", "operador_demo", "/", 1024, 2048)).softKb, 1024);
  const nfs = await connector.getLinuxNfsExportState(serverRecord, credentials, "datos");
  assert.equal(nfs.path, "/srv/datos");
  assert.equal((await connector.setLinuxNfsExport(serverRecord, credentials, "datos", "/srv/datos 192.168.243.0/24(rw,sync)")).present, true);
  assert.equal((await connector.getLinuxSambaShareState(serverRecord, credentials, "docs")).readOnly, true);
  assert.equal((await connector.setLinuxSambaShare(serverRecord, credentials, "docs", "/var/www", "/var/www/html", true, true)).present, true);
  assert.equal((await connector.getLinuxQuotaInventory(serverRecord, credentials)).supported, false);
  assert.equal((await connector.getLinuxSharesInventory(serverRecord, credentials)).supported, true);
  await assert.rejects(() => connector.getLinuxFileAclState(serverRecord, credentials, "/var/www", "/etc/passwd"), /raíz permitida/);
  await assert.rejects(() => connector.setLinuxFileAcl(serverRecord, credentials, "/var/www", "/var/www/html/demo.txt", [{ type: "user", name: "bad name", permissions: "r-x" }]), /ACL/);
  await assert.rejects(() => connector.setLinuxQuota(serverRecord, credentials, "user", "operador_demo", "/", 3000, 2000), /cuota/);
  await assert.rejects(() => connector.getLinuxNfsExportState(serverRecord, credentials, "../bad"), /nombre/);
});
