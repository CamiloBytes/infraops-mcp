import assert from "node:assert/strict";
import { test } from "node:test";
import { buildWebPageDestination, parseFileRoots } from "@infraops/contracts";

test("web publishing module: buildWebPageDestination comparte unión y validación", () => {
  assert.deepEqual(buildWebPageDestination({ os: "linux", basePath: "/srv/demo", subfolder: "sitios/mi-pagina", fileName: "index.html" }), {
    directory: "/srv/demo/sitios/mi-pagina",
    path: "/srv/demo/sitios/mi-pagina/index.html",
    fileName: "index.html",
    subfolderError: null,
  });
  assert.deepEqual(buildWebPageDestination({ os: "windows", basePath: "C:\\inetpub\\wwwroot", subfolder: "sitios/mi-pagina" }), {
    directory: "C:\\inetpub\\wwwroot\\sitios\\mi-pagina",
    path: "C:\\inetpub\\wwwroot\\sitios\\mi-pagina\\index.html",
    fileName: "index.html",
    subfolderError: null,
  });
  assert.equal(buildWebPageDestination({ os: "linux", basePath: "/srv/demo", subfolder: "../etc" }).subfolderError !== null, true);
  assert.equal(buildWebPageDestination({ os: "windows", basePath: "C:\\Shares", subfolder: "a/./b" }).subfolderError !== null, true);
});

test("web publishing module: parseFileRoots es la allowlist única para backend y panel", () => {
  assert.deepEqual(parseFileRoots(["/srv/demo/", "/srv/demo", "/opt/app"], "linux"), { ok: true, roots: ["/srv/demo", "/opt/app"] });
  assert.deepEqual(parseFileRoots(["C:/Shares/", "C:\\Shares"], "windows"), { ok: true, roots: ["C:\\Shares"] });
  assert.equal(parseFileRoots(["/"], "linux").ok, false);
  assert.equal(parseFileRoots(["C:\\"], "windows").ok, false);
  assert.equal(parseFileRoots(["/srv/../etc"], "linux").ok, false);
  assert.equal(parseFileRoots(["C:\\Shares\\..\\Windows"], "windows").ok, false);
  assert.equal(parseFileRoots(Array.from({ length: 21 }, (_, index) => `/srv/${index}`), "linux").ok, false);
});
