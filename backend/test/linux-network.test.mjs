import assert from "node:assert/strict";
import { test } from "node:test";

const { parseLinuxNetworkInventory, parseLinuxNetworkTopologyState } = await import("../dist/connectors/linux-network.js");

test("linux network: Debian con ifupdown no marca systemd-networkd solo por existir networkctl", () => {
  const inventory = parseLinuxNetworkInventory([
    "==LINK==",
    "2: ens33: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000 link/ether 00:0c:29:76:be:c1 brd ff:ff:ff:ff:ff:ff",
    "==ADDR==",
    "2: ens33    inet 192.168.243.132/24 brd 192.168.243.255 scope global dynamic ens33",
    "==ROUTE==",
    "default via 192.168.243.2 dev ens33 proto dhcp src 192.168.243.132 metric 1002",
    "==DNS==",
    "nameserver 192.168.243.2",
    "search localdomain",
    "==PROVIDER==",
    "HAVE:networkctl",
    "IFUPDOWN_PRESENT=1",
  ].join("\n"));
  assert.equal(inventory.supported, true);
  assert.deepEqual(inventory.providers, { netplan: false, networkManager: false, networkd: false, ifupdown: true });
  assert.deepEqual(inventory.dns, { servers: ["192.168.243.2"], search: ["localdomain"] });
});

test("linux network: systemd-networkd activo y proveedores netplan/NetworkManager se detectan", () => {
  const inventory = parseLinuxNetworkInventory([
    "==LINK==",
    "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000 link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff",
    "==PROVIDER==",
    "HAVE:netplan",
    "HAVE:nmcli",
    "HAVE:networkctl",
    "NM_ACTIVE=1",
    "ND_ACTIVE=1",
  ].join("\n"));
  assert.deepEqual(inventory.providers, { netplan: true, networkManager: true, networkd: true, ifupdown: false });
  assert.equal(inventory.links[0]?.name, "eth0");
  assert.equal(inventory.links[0]?.kind, "ethernet");
});

test("linux network: parser de estado de topología normaliza proveedor", () => {
  assert.deepEqual(parseLinuxNetworkTopologyState("1|1|networkmanager"), { available: true, exists: true, provider: "networkmanager" });
  assert.deepEqual(parseLinuxNetworkTopologyState("1|0|ifupdown"), { available: true, exists: false, provider: "ifupdown" });
  assert.deepEqual(parseLinuxNetworkTopologyState("0|0|none"), { available: false, exists: false, provider: null });
});
