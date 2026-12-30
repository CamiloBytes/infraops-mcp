import assert from "node:assert/strict";
import { test } from "node:test";

const { parseLinuxHardeningInventory } = await import("../dist/connectors/linux-hardening.js");

test("hardening Linux: parsea UID 0, sudoers, SSH, SUID, PAM, login.defs, permisos y servicios", () => {
  const inventory = parseLinuxHardeningInventory([
    "==UID0==", "root", "toor",
    "==SUDO==", "infraops-web", "%sudo ALL=(ALL:ALL) ALL",
    "==SSH==", "permitrootlogin no", "passwordauthentication no", "pubkeyauthentication yes", "x11forwarding no", "maxauthtries 3", "permitemptypasswords no",
    "==SUID==", "/usr/bin/sudo", "/usr/bin/passwd",
    "==PAM==", "common-auth", "sshd",
    "==LOGIN==", "UMASK 027", "PASS_MAX_DAYS 90", "PASS_MIN_DAYS 7", "PASS_WARN_AGE 14", "ENCRYPT_METHOD SHA512",
    "==FILES==", "640|root|shadow|/etc/shadow", "644|root|root|/etc/passwd",
    "==SERVICES==", "fail2ban=1", "auditd=0", "apparmor=1", "ufw=1", "selinux=0",
  ].join("\n"));
  assert.equal(inventory.supported, true);
  assert.deepEqual(inventory.uidZeroUsers, ["root", "toor"]);
  assert.ok(inventory.sudoersFiles.includes("%sudo ALL=(ALL:ALL) ALL"));
  assert.equal(inventory.sudoersFiles.includes("infraops-web"), true);
  assert.deepEqual(inventory.ssh, {
    permitRootLogin: "no", passwordAuthentication: "no", pubkeyAuthentication: "yes",
    x11Forwarding: "no", maxAuthTries: "3", permitEmptyPasswords: "no",
  });
  assert.deepEqual(inventory.suidFiles, ["/usr/bin/sudo", "/usr/bin/passwd"]);
  assert.deepEqual(inventory.pamServices, ["common-auth", "sshd"]);
  assert.deepEqual(inventory.loginDefs, { umask: "027", passMaxDays: "90", passMinDays: "7", passWarnAge: "14", encryptMethod: "SHA512" });
  assert.deepEqual(inventory.fileModes[0], { path: "/etc/shadow", mode: "640", owner: "root", group: "shadow" });
  assert.deepEqual(inventory.securityServices, { fail2ban: true, auditd: false, apparmor: true, selinux: false, ufw: true });
});
