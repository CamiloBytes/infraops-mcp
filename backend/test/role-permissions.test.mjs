import assert from "node:assert/strict";
import { test } from "node:test";
import { hasPermission } from "@infraops/contracts";

const { can, setRolePermissionOverrides, replaceRolePermissionOverrides } = await import("../dist/services/authorization-service.js");

const readerUser = { id: "u1", email: "r@test", displayName: "Reader", role: "reader", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const adminUser = { ...readerUser, id: "u2", role: "admin" };

test("sin sobrescrituras usa los permisos por defecto del rol", () => {
  assert.equal(hasPermission("reader", {}, "servers:read"), true);
  assert.equal(hasPermission("reader", {}, "users:write"), false);
  assert.equal(hasPermission("admin", {}, "settings:manage"), true);
});

test("la sobrescritura de usuario tiene prioridad sobre la de rol y sobre el defecto", () => {
  assert.equal(hasPermission("admin", { "servers:read": false }, "servers:read", {}), false);
  assert.equal(hasPermission("admin", { "servers:read": true }, "servers:read", { "servers:read": false }), true);
  assert.equal(hasPermission("reader", { "audit:read": false }, "audit:read", { "audit:read": true }), false);
});

test("la sobrescritura de rol agrega o quita permisos respecto al defecto", () => {
  assert.equal(hasPermission("reader", {}, "audit:read", { "audit:read": true }), true);
  assert.equal(hasPermission("admin", {}, "users:write", { "users:write": false }), false);
});

test("servers:read derivado también respeta rol y usuario", () => {
  assert.equal(hasPermission("admin", {}, "services:read", { "servers:read": false }), false);
  assert.equal(hasPermission("admin", { "servers:read": true }, "services:read", { "servers:read": false }), true);
  assert.equal(hasPermission("reader", { "servers:read": false }, "servers:connect", {}), false);
});

test("el cache de roles del backend afecta can() y se puede reemplazar", () => {
  replaceRolePermissionOverrides([{ role: "reader", overrides: { "audit:read": true } }]);
  assert.equal(can(readerUser, "audit:read"), true);
  assert.equal(can(readerUser, "users:write"), false);

  setRolePermissionOverrides("reader", { "audit:read": true, "users:write": true });
  assert.equal(can(readerUser, "users:write"), true);

  const withUserOverride = { ...readerUser, permissionOverrides: { "users:write": false } };
  assert.equal(can(withUserOverride, "users:write"), false);

  replaceRolePermissionOverrides([]);
  assert.equal(can(readerUser, "audit:read"), false);
  assert.equal(can(adminUser, "settings:manage"), true);
});
