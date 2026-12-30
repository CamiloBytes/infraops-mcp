import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";

Object.assign(process.env, {
  NODE_ENV: "test",
  PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
});

const { parseLinuxSystemInventory, emptyLinuxSystemInventory } = await import("../dist/connectors/linux-inventory.js");

const fixture = [
  "==HOSTNAME==", "infraops",
  "==OS_RELEASE==", 'ID=ubuntu', 'VERSION_ID="26.04"', 'PRETTY_NAME="Ubuntu 26.04 LTS"',
  "==KERNEL==", "Linux 7.0.0-56-generic",
  "==ARCH==", "x86_64",
  "==VIRT==", "kvm",
  "==BOOT==", "2026-12-29T18:00:00Z",
  "==UPTIME==", "up 3 hours",
  "==TZ==", "America/Bogota",
  "==LOCALE==", "es_CO.UTF-8",
  "==PKGMGR==", "apt-get ",
  "==CPU==", "AMD EPYC",
  "==CPUCOUNT==", "2",
  "==LOAD==", "0.25 0.20 0.10",
  "==MEMINFO==", "MemTotal: 5242880", "MemAvailable: 4000000", "SwapTotal: 1048576", "SwapFree: 1048576",
  "==FAILED==", "nginx.service loaded failed failed nginx",
  "==TIMERS==", "apt-daily.timer Mon 2026-12-29 06:00:00 UTC 2h left Mon 2026-12-29 06:00:00 UTC 1d ago apt-daily.timer",
  "==SOCKETS==", "ssh.socket loaded active listening OpenSSH Server Socket",
  "==LSBLK==", '{"blockdevices":[{"name":"sda","size":"20G","type":"disk","mountpoint":null,"fstype":null},{"name":"sda1","size":"20G","type":"part","mountpoint":"/","fstype":"ext4"}]}',
  "==PVS==", "  /dev/sdb 20.00g -- 0 0",
  "==VGS==", "  vg0 1 2 0 wz--n- 20.00g 0",
  "==LVS==", "  root vg0 -wi-ao---- 20.00g",
  "==MDSTAT==", "Personalities : [raid1]", "md0 : active raid1 sda1[0] sdb1[1]",
  "==SMART==", "yes",
  "==INODES==", "Filesystem Inodes IUsed IFree IUse% Mounted on", "/dev/sda1 100 10 90 10% /",
  "==LINKS==", "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000 link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff",
  "==ROUTES==", "default via 192.168.243.1 dev eth0 proto static",
  "==FWBACKENDS==", "ufw nft ",
  "==SELINUX==", "unavailable",
  "==APPARMOR==", "enabled",
  "==UIDZERO==", "root", "toor",
  "==SUDOGROUP==", "sudo:operador,cparra",
  "==WHO==", "cparra pts/0 2026-12-29 20:00",
  "==LAST==", "cparra pts/0 192.168.243.1 Mon Dec 29 20:00 still logged in",
  "==KERNELS==", "vmlinuz-7.0.0-56-generic", "vmlinuz-7.0.0-55-generic",
  "==CONTAINER_VERSIONS==", "docker:Docker version 27.0.1, build abc",
  "==CONTAINER_STATES==", "docker:active",
].join("\n");

test("linux inventory: parsea sistema, recursos, systemd, almacenamiento, red, seguridad y contenedores", () => {
  const inventory = parseLinuxSystemInventory(fixture);
  assert.equal(inventory.supported, true);
  assert.equal(inventory.system.hostname, "infraops");
  assert.equal(inventory.system.osId, "ubuntu");
  assert.equal(inventory.system.osVersion, "26.04");
  assert.equal(inventory.system.osPretty, "Ubuntu 26.04 LTS");
  assert.equal(inventory.system.virtualization, "kvm");
  assert.equal(inventory.system.bootTime, "2026-12-29T18:00:00Z");
  assert.deepEqual(inventory.system.packageManagers, ["apt-get"]);
  assert.deepEqual(inventory.resources, {
    cpuModel: "AMD EPYC", cpuCount: 2, loadAverage: "0.25 0.20 0.10",
    memoryTotalKb: 5242880, memoryAvailableKb: 4000000, swapTotalKb: 1048576, swapFreeKb: 1048576,
  });
  assert.deepEqual(inventory.systemd.failedUnits, ["nginx.service"]);
  assert.deepEqual(inventory.systemd.timers, ["apt-daily.timer"]);
  assert.deepEqual(inventory.systemd.sockets, ["ssh.socket"]);
  assert.equal(inventory.storage.blockDevices.length, 2);
  assert.equal(inventory.storage.blockDevices[1].mountpoint, "/");
  assert.equal(inventory.storage.blockDevices[1].fstype, "ext4");
  assert.equal(inventory.storage.lvm.pvs.length, 1);
  assert.equal(inventory.storage.lvm.vgs.length, 1);
  assert.equal(inventory.storage.lvm.lvs.length, 1);
  assert.equal(inventory.storage.raid.length, 2);
  assert.equal(inventory.storage.smartAvailable, true);
  assert.deepEqual(inventory.storage.inodes, [{ filesystem: "/dev/sda1", inodes: 100, used: 10, usePercent: "10%" }]);
  assert.deepEqual(inventory.network.links, [{ name: "eth0", mtu: 1500, state: "UP", mac: "52:54:00:12:34:56" }]);
  assert.equal(inventory.network.defaultRoute, "default via 192.168.243.1 dev eth0 proto static");
  assert.deepEqual(inventory.network.firewallBackends, ["ufw", "nft"]);
  assert.deepEqual(inventory.security.selinux, { available: false, mode: null });
  assert.deepEqual(inventory.security.apparmor, { available: true, enabled: true });
  assert.deepEqual(inventory.security.uidZeroUsers, ["root", "toor"]);
  assert.deepEqual(inventory.security.sudoGroupMembers, ["sudo:operador,cparra"]);
  assert.equal(inventory.security.activeSessions.length, 1);
  assert.equal(inventory.security.lastLogins.length, 1);
  assert.deepEqual(inventory.packages.kernelPackages, ["vmlinuz-7.0.0-56-generic", "vmlinuz-7.0.0-55-generic"]);
  assert.deepEqual(inventory.containers, [{ name: "docker", version: "Docker version 27.0.1, build abc", active: true }]);
});

test("linux inventory: salida vacía devuelve estructura estable y el stub no soportado es false", () => {
  const empty = parseLinuxSystemInventory("");
  assert.equal(empty.supported, true);
  assert.equal(empty.system.hostname, null);
  assert.deepEqual(empty.systemd.failedUnits, []);
  assert.deepEqual(empty.storage.blockDevices, []);
  assert.deepEqual(empty.network.links, []);
  assert.equal(emptyLinuxSystemInventory().supported, false);
  assert.deepEqual(emptyLinuxSystemInventory().containers, []);
});
