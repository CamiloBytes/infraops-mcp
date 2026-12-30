import assert from "node:assert/strict";
import { test } from "node:test";

const {
  parseLinuxStorageInventory,
  parseLinuxLvmState,
  parseLinuxFstabState,
  parseLinuxMkfsState,
  parseLinuxFsState,
} = await import("../dist/connectors/linux-storage.js");

test("almacenamiento Linux: parser de inventario, fstab, LVM, mkfs y filesystem", () => {
  const inventory = parseLinuxStorageInventory([
    "MOUNT=/dev/sda1|/|ext4|rw,relatime",
    "FSTAB=/dev/sda1|/|ext4|errors=remount-ro",
    "LVM_AVAILABLE=1",
    "PV=/dev/sdb|vg_demo|10737418240|5368709120",
    "VG=vg_demo|10737418240|5368709120|1",
    "LV=lv_demo|vg_demo|1073741824|lwi-a-----",
    "LV=snap_demo|vg_demo|536870912|swi-a-s---",
  ].join("\n"));
  assert.equal(inventory.supported, true);
  assert.deepEqual(inventory.mounts[0], { device: "/dev/sda1", mountpoint: "/", fstype: "ext4", options: "rw,relatime" });
  assert.equal(inventory.fstab[0]?.vfstype, "ext4");
  assert.equal(inventory.lvm.available, true);
  assert.equal(inventory.lvm.pvs[0]?.freeBytes, 5368709120);
  assert.equal(inventory.lvm.vgs[0]?.pvCount, 1);
  assert.equal(inventory.lvm.lvs.find((lv) => lv.name === "snap_demo")?.snapshot, true);
  assert.equal(inventory.lvm.lvs.find((lv) => lv.name === "lv_demo")?.snapshot, false);

  assert.deepEqual(parseLinuxLvmState("1|1|536870912"), { available: true, present: true, sizeBytes: 536870912 });
  assert.equal(parseLinuxLvmState("0|0|").available, false);
  assert.deepEqual(parseLinuxFstabState("1|1|1|/dev/sdb1|/srv/datos|ext4|defaults,noatime"), {
    available: true, present: true, mounted: true, device: "/dev/sdb1", mountpoint: "/srv/datos", fstype: "ext4", options: "defaults,noatime",
  });
  assert.deepEqual(parseLinuxMkfsState("1|1|0|ext4"), { available: true, exists: true, mounted: false, fstype: "ext4" });
  assert.deepEqual(parseLinuxFsState("1|1|1|ext4|/dev/sdb1|2000000000|1000000000"), {
    available: true, exists: true, mounted: true, fstype: "ext4", device: "/dev/sdb1", deviceBytes: 2000000000, fsBytes: 1000000000,
  });
});
