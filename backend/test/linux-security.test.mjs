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

const { parseLinuxSecurityInventory, emptyLinuxSecurityInventory, linuxSelinuxBooleans } = await import("../dist/connectors/linux-security.js");
const { SshConnector } = await import("../dist/connectors/ssh-connector.js");

const inventoryFixture = [
  "SELINUX_AVAILABLE=1",
  "SELINUX_MODE=enforcing",
  "SELINUX_POLICY=targeted",
  "SELINUX_BOOLEAN=httpd_can_network_connect=off",
  "SELINUX_BOOLEAN=httpd_can_network_relay=on",
  "APPARMOR_AVAILABLE=1",
  "APPARMOR_ENABLED=1",
  "APPARMOR_MANAGEABLE=1",
  "APPARMOR_PROFILE=docker-default=enforce",
  "APPARMOR_PROFILE=/usr/sbin/cupsd=complain",
].join("\n");

test("inventario de seguridad Linux: parsea SELinux y AppArmor normalizados", () => {
  const inventory = parseLinuxSecurityInventory(inventoryFixture);
  assert.equal(inventory.supported, true);
  assert.deepEqual(inventory.selinux, {
    available: true,
    mode: "enforcing",
    policy: "targeted",
    booleans: [
      { name: "httpd_can_network_connect", enabled: false },
      { name: "httpd_can_network_relay", enabled: true },
    ],
  });
  assert.deepEqual(inventory.apparmor, {
    available: true,
    enabled: true,
    manageable: true,
    profiles: [
      { name: "/usr/sbin/cupsd", mode: "complain" },
      { name: "docker-default", mode: "enforce" },
    ],
  });
  assert.equal(emptyLinuxSecurityInventory(false).supported, false);
  assert.deepEqual(emptyLinuxSecurityInventory().selinux.booleans, []);
  assert.ok(linuxSelinuxBooleans.includes("httpd_can_network_connect"));
  const empty = parseLinuxSecurityInventory("");
  assert.equal(empty.selinux.available, false);
  assert.equal(empty.selinux.mode, null);
  assert.equal(empty.apparmor.enabled, false);
  assert.equal(empty.apparmor.manageable, false);
});

test("SSH: seguridad Linux usa el helper root con estados y cambios validados", async () => {
  const commands = [];
  let selinuxMode = "enforcing";
  let booleanValue = "off";
  let apparmorMode = "enforce";
  const connector = new SshConnector(async (_server, _credentials, command) => {
    commands.push(command);
    if (command === "sudo -n /usr/local/sbin/infraops-security-helper inventory 2>/dev/null || true") return inventoryFixture;
    if (command === "sudo -n /usr/local/sbin/infraops-security-helper selinux-mode-state 2>/dev/null || true") return `1|${selinuxMode}\n`;
    if (command === "sudo -n /usr/local/sbin/infraops-security-helper selinux-mode-set permissive") { selinuxMode = "permissive"; return ""; }
    if (command === "sudo -n /usr/local/sbin/infraops-security-helper selinux-mode-set enforcing") { selinuxMode = "enforcing"; return ""; }
    if (command === "sudo -n /usr/local/sbin/infraops-security-helper selinux-boolean-state httpd_can_network_connect 2>/dev/null || true") return `1|1|${booleanValue}\n`;
    if (command === "sudo -n /usr/local/sbin/infraops-security-helper selinux-boolean-set httpd_can_network_connect on") { booleanValue = "on"; return ""; }
    if (command === "sudo -n /usr/local/sbin/infraops-security-helper apparmor-profile-state 'docker-default' 2>/dev/null || true") return `1|1|${apparmorMode}|1\n`;
    if (command === "sudo -n /usr/local/sbin/infraops-security-helper apparmor-profile-set 'docker-default' complain") { apparmorMode = "complain"; return ""; }
    throw new Error(`comando no esperado: ${command}`);
  });
  const serverRecord = { id: randomUUID(), connector: "ssh", host: "fixture.example.test", port: 22, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const inventory = await connector.getLinuxSecurityInventory(serverRecord, credentials);
  assert.equal(inventory.selinux.mode, "enforcing");
  assert.equal(inventory.apparmor.profiles.length, 2);
  assert.deepEqual(await connector.getLinuxSelinuxModeState(serverRecord, credentials), { available: true, mode: "enforcing" });
  assert.deepEqual(await connector.setLinuxSelinuxMode(serverRecord, credentials, "permissive"), { available: true, mode: "permissive" });
  assert.deepEqual(await connector.getLinuxSelinuxBooleanState(serverRecord, credentials, "httpd_can_network_connect"), { available: true, exists: true, enabled: false });
  assert.deepEqual(await connector.setLinuxSelinuxBoolean(serverRecord, credentials, "httpd_can_network_connect", true), { available: true, exists: true, enabled: true });
  assert.deepEqual(await connector.getLinuxApparmorProfileState(serverRecord, credentials, "docker-default"), { available: true, exists: true, mode: "enforce", manageable: true });
  assert.deepEqual(await connector.setLinuxApparmorProfileMode(serverRecord, credentials, "docker-default", "complain"), { available: true, exists: true, mode: "complain", manageable: true });
  await assert.rejects(() => connector.getLinuxSelinuxBooleanState(serverRecord, credentials, "booleano_no_permitido"), /no está permitido/);
  await assert.rejects(() => connector.getLinuxApparmorProfileState(serverRecord, credentials, "bad profile;rm"), /perfil AppArmor/);
  await assert.rejects(() => connector.setLinuxSelinuxMode(serverRecord, credentials, "disabled"), /modo SELinux/);
});
