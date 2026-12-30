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

const { parseLinuxSystemInventory } = await import("../dist/connectors/linux-inventory.js");
const { parsePendingUpdates, parseFirewalldPortRuleState, stripRpmArchitecture } = await import("../dist/connectors/operations-parsers.js");

function distroFixture({ id, version, pretty, packageManagers }) {
  return [
    "==HOSTNAME==", "host-" + id,
    "==OS_RELEASE==", `ID=${id}`, `VERSION_ID="${version}"`, `PRETTY_NAME="${pretty}"`,
    "==KERNEL==", "Linux 6.8.0-generic",
    "==ARCH==", "x86_64",
    "==VIRT==", "kvm",
    "==INIT==", "systemd",
    "==PKGMGR==", packageManagers + " ",
    "==TIMERS==", "",
  ].join("\n");
}

test("multi-distro: Debian, Rocky, AlmaLinux y SUSE parsean sistema y gestor de paquetes", () => {
  const cases = [
    { id: "debian", version: "12", pretty: "Debian GNU/Linux 12 (bookworm)", packageManagers: "apt-get", expected: ["apt-get"] },
    { id: "rocky", version: "9.4", pretty: "Rocky Linux 9.4 (Blue Onyx)", packageManagers: "dnf yum", expected: ["dnf", "yum"] },
    { id: "almalinux", version: "9.4", pretty: "AlmaLinux 9.4 (Seafoam Ocelot)", packageManagers: "dnf yum", expected: ["dnf", "yum"] },
    { id: "opensuse-leap", version: "15.5", pretty: "openSUSE Leap 15.5", packageManagers: "zypper", expected: ["zypper"] },
  ];
  for (const item of cases) {
    const inventory = parseLinuxSystemInventory(distroFixture(item));
    assert.equal(inventory.supported, true, item.id);
    assert.equal(inventory.system.osId, item.id, item.id);
    assert.equal(inventory.system.osVersion, item.version, item.id);
    assert.equal(inventory.system.osPretty, item.pretty, item.id);
    assert.equal(inventory.system.initSystem, "systemd", item.id);
    assert.deepEqual(inventory.system.packageManagers, item.expected, item.id);
  }
});

test("multi-distro: actualizaciones pendientes de apt, dnf/yum y zypper se normalizan", () => {
  const apt = parsePendingUpdates("curl|8.5.0-1ubuntu1|8.5.0-1ubuntu2|noble-updates\nopenssl|3.0.13|3.0.14|noble-security\n");
  const dnf = parsePendingUpdates("kernel|5.14.0-427|5.14.0-427.13.1|baseos\nopenssl|3.0.7-27|3.0.7-28|baseos\n");
  const zypper = parsePendingUpdates("kernel-default|6.4.0-150500.53.1|6.4.0-150500.55.19|repo-sle-update\ncurl|8.0.1-150500.5.1|8.0.1-150600.6.1|repo-sle-update\n");
  assert.deepEqual(apt.map((item) => item.name), ["curl", "openssl"]);
  assert.deepEqual(dnf.map((item) => item.repository), ["baseos", "baseos"]);
  assert.equal(dnf[0]?.availableVersion, "5.14.0-427.13.1");
  assert.deepEqual(zypper.map((item) => item.name), ["kernel-default", "curl"]);
  assert.equal(zypper[1]?.currentVersion, "8.0.1-150500.5.1");
  assert.equal(zypper[1]?.availableVersion, "8.0.1-150600.6.1");
});

test("multi-distro: firewalld normaliza estado y puerto permanente", () => {
  assert.deepEqual(parseFirewalldPortRuleState("STATE=running\nPERMANENT=yes\n"), { active: true, present: true });
  assert.deepEqual(parseFirewalldPortRuleState("STATE=not running\nPERMANENT=no\n"), { active: false, present: false });
});

test("multi-distro: nombres de paquetes RPM con arquitectura se normalizan", () => {
  assert.equal(stripRpmArchitecture("kernel.x86_64"), "kernel");
  assert.equal(stripRpmArchitecture("cockpit.noarch"), "cockpit");
  assert.equal(stripRpmArchitecture("glibc.aarch64"), "glibc");
  assert.equal(stripRpmArchitecture("python3.12"), "python3.12");
});
