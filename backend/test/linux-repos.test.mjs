import assert from "node:assert/strict";
import { test } from "node:test";

const { parseLinuxRepositoriesInventory } = await import("../dist/connectors/linux-repos.js");

function encoded(value) {
  return Buffer.from(value, "utf8").toString("base64");
}

function commandOutput({ manager = "dnf", files = {}, keys = [] }) {
  const lines = [`MANAGER=${manager}`];
  for (const [path, content] of Object.entries(files)) lines.push(`REPOFILE=${encoded(path)}|${encoded(content)}`);
  for (const key of keys) lines.push(`KEYFILE=${encoded(key)}`);
  return lines.join("\n");
}

test("repositorios: parsea .repo de dnf, enabled y estado de firma", () => {
  const content = [
    "[baseos]",
    "name=Rocky Linux $releasever - BaseOS",
    "baseurl=https://dl.rockylinux.org/pub/rocky/$releasever/BaseOS/$basearch/os/",
    "enabled=1",
    "gpgcheck=1",
    "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-10",
    "",
    "[extras]",
    "name=Extras",
    "baseurl=https://dl.rockylinux.org/pub/rocky/$releasever/extras/$basearch/os/",
    "enabled=0",
    "gpgcheck=1",
    "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-10",
    "",
    "[insecure]",
    "baseurl=https://example.invalid/repo",
    "gpgcheck=0",
    "gpgkey=http://example.invalid/key.asc",
  ].join("\n");
  const inventory = parseLinuxRepositoriesInventory(commandOutput({
    manager: "dnf",
    files: { "/etc/yum.repos.d/rocky.repo": content },
    keys: ["/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-10"],
  }));
  assert.equal(inventory.supported, true);
  assert.equal(inventory.manager, "dnf");
  assert.equal(inventory.repositories.length, 3);
  const baseos = inventory.repositories.find((repo) => repo.id === "rocky.repo:baseos");
  assert.equal(baseos?.enabled, true);
  assert.equal(baseos?.signatureStatus, "ok");
  const extras = inventory.repositories.find((repo) => repo.id === "rocky.repo:extras");
  assert.equal(extras?.enabled, false);
  const insecure = inventory.repositories.find((repo) => repo.id === "rocky.repo:insecure");
  assert.equal(insecure?.signatureStatus, "disabled");
});

test("repositorios: parsea apt deb822, signed-by ausente y línea .list deshabilitada", () => {
  const sources = [
    "Types: deb",
    "URIs: http://archive.ubuntu.com/ubuntu/",
    "Suites: noble noble-updates",
    "Components: main restricted",
    "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg",
    "",
    "Types: deb",
    "URIs: https://example.invalid/repo",
    "Suites: stable",
    "Components: main",
    "Signed-By: /usr/share/keyrings/missing-keyring.gpg",
    "Enabled: no",
  ].join("\n");
  const list = "# INFRAOPS-DISABLED deb [signed-by=/etc/apt/keyrings/demo.gpg] https://example.invalid/list stable main\n";
  const inventory = parseLinuxRepositoriesInventory(commandOutput({
    manager: "apt",
    files: {
      "/etc/apt/sources.list.d/ubuntu.sources": sources,
      "/etc/apt/sources.list.d/demo.list": list,
    },
    keys: ["/usr/share/keyrings/ubuntu-archive-keyring.gpg", "/etc/apt/keyrings/demo.gpg"],
  }));
  assert.equal(inventory.manager, "apt");
  const ubuntu = inventory.repositories.find((repo) => repo.id === "ubuntu.sources:1");
  assert.equal(ubuntu?.enabled, true);
  assert.deepEqual(ubuntu?.suites, ["noble", "noble-updates"]);
  assert.equal(ubuntu?.signatureStatus, "ok");
  const missing = inventory.repositories.find((repo) => repo.id === "ubuntu.sources:2");
  assert.equal(missing?.enabled, false);
  assert.equal(missing?.signatureStatus, "missing-key");
  const disabled = inventory.repositories.find((repo) => repo.id === "demo.list:1");
  assert.equal(disabled?.enabled, false);
  assert.equal(disabled?.keyPresent, true);
});
