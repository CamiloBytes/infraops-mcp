import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const dependencies = process.argv[2];
if (!dependencies) throw Error("Indica la carpeta temporal que contiene happy-dom");
const { Window } = await import(pathToFileURL(join(dependencies, "node_modules/happy-dom/lib/index.js")));
const assets = join(import.meta.dirname, "../../../frontend/dist/assets");
const entry = readdirSync(assets).find((name) => /^index-.*\.js$/.test(name));
const script = pathToFileURL(join(assets, entry));
const hostOne = randomUUID();
const hostTwo = randomUUID();
const detail = `/servidores/${hostOne}?tab=salud#datos`;
const person = { id: randomUUID(), role: "reader", provider: "local", allowedServerIds: null, permissionOverridesJson: "{}", displayName: "Persona de prueba" };
const inventory = [
  { id: hostOne, name: "Host anterior", host: "anterior.example.test" },
  { id: hostTwo, name: "Host activo", host: "activo.example.test" },
].map((host) => ({ ...host, os: "linux", connector: "ssh", port: 22, tags: [], createdAt: new Date().toISOString() }));
const health = { hostname: "fixture", os: "Linux", uptime: "2d", cpuLoad: "2%", memory: "3 GiB", disk: "4 GiB" };
const reply = (status, body) => Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } }));

async function until(check, label) {
  const deadline = Date.now() + 4_000;
  while (Date.now() < deadline) {
    if (check()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw Error(label + ": " + document.body.textContent);
}

async function scenario(path, fetchFixture, body) {
  const win = new Window({ url: "https://infraops.example.test" + path });
  for (const [key, value] of Object.entries({
    window: win, self: win, document: win.document, history: win.history, location: win.location,
    navigator: win.navigator, MutationObserver: win.MutationObserver, FormData: win.FormData,
    fetch: fetchFixture,
  })) {
    Object.defineProperty(globalThis, key, { configurable: true, value, writable: true });
  }
  document.body.innerHTML = '<div id="root"></div>';
  try {
    await import(script.href + "?" + randomUUID());
    await body(win);
  } finally {
    await win.happyDOM.close();
  }
}

const h = () => document.body.textContent;
const isTitle = (title) => document.querySelector("h1")?.textContent === title;
function panelData(query, id) {
  if (query.includes("serverHealth")) return { serverHealth: health };
  if (query.includes("checkServerConnection")) return { checkServerConnection: { connected: true, message: "Conexión confirmada" } };
  if (query.includes("services")) return { services: [{ name: id === hostOne ? "anterior.service" : "activo.service", state: "running" }] };
  if (query.includes("servers")) return { servers: inventory };
  if (query.includes("actions")) return { actions: [] };
  throw Error("Consulta inesperada: " + query);
}

await scenario(detail, (path, options) => {
  if (path === "/api/auth/me") return reply(401, { error: "Inicia sesión" });
  if (path === "/api/auth/providers") return reply(200, { sso: true, local: true });
  if (path === "/api/auth/local") {
    assert.equal(JSON.parse(options.body).email, "fixture@example.test");
    return reply(200, { user: person });
  }
  const { query, variables } = JSON.parse(options.body);
  return reply(200, { data: panelData(query, variables.id) });
}, async (win) => {
  await until(() => document.querySelector("form"), "no apareció el inicio de sesión");
  const login = new URL(win.location.href);
  assert.equal(login.pathname, "/login");
  assert.equal(login.searchParams.get("returnTo"), detail);
  assert.equal(new URL(document.querySelector('a[href^="/auth/oidc"]').href).searchParams.get("returnTo"), detail);
  document.querySelector('input[name="email"]').value = "fixture@example.test";
  document.querySelector('input[name="password"]').value = randomUUID();
  document.querySelector("form").dispatchEvent(new win.Event("submit", { bubbles: true, cancelable: true }));
  await until(() => isTitle("Host anterior") && h().includes("anterior.service"), "el inicio local no volvió al detalle");
  assert.equal(win.location.pathname + win.location.search + win.location.hash, detail);
});
console.log("OK: 401 redirige a login, conserva destino para SSO y vuelve al detalle tras login local");

await scenario("/usuarios", (path) => {
  assert.equal(path, "/api/auth/me");
  return reply(403, { error: "Acceso denegado" });
}, async (win) => {
  await until(() => h().includes("Acceso denegado"), "no se mostró 403");
  assert.equal(win.location.pathname, "/usuarios");
});
console.log("OK: 403 de sesión muestra acceso denegado y no pide login");

let unavailable = true;
await scenario("/auditoria", (path) => {
  if (path === "/api/auth/providers") return reply(200, { local: true, sso: false });
  return unavailable ? Promise.reject(new TypeError("API indisponible")) : reply(401, {});
}, async (win) => {
  await until(() => h().includes("InfraOps no está disponible"), "no se mostró indisponibilidad");
  assert.equal(win.location.pathname, "/auditoria");
  unavailable = false;
  [...document.querySelectorAll("button")].find((button) => button.textContent === "Reintentar").click();
  await until(() => document.querySelector("form"), "el reintento no llegó al login");
  assert.equal(new URL(win.location.href).searchParams.get("returnTo"), "/auditoria");
});
console.log("OK: caída de la API muestra reintento y recupera el flujo de sesión");

await scenario("/usuarios", (path) => {
  assert.equal(path, "/api/auth/me");
  return reply(200, { user: person });
}, async (win) => {
  await until(() => h().includes("Acceso denegado"), "lector abrió usuarios");
  assert.equal(win.location.pathname, "/usuarios");
  assert.equal(document.querySelector('a[href="/usuarios"]'), null);
});
console.log("OK: lector sin permiso no carga datos ni muestra enlace de usuarios");

const started = new Set();
const cancelled = new Set();
await scenario("/servidores/" + hostOne, (path, options) => {
  if (path === "/api/auth/me") return reply(200, { user: person });
  const { query, variables } = JSON.parse(options.body);
  if (variables.id === hostOne) {
    const operation = query.includes("serverHealth") ? "salud"
      : query.includes("checkServerConnection") ? "conexión" : "servicios";
    started.add(operation);
    return new Promise((_resolve, reject) => {
      options.signal.addEventListener("abort", () => {
        cancelled.add(operation);
        reject(options.signal.reason);
      }, { once: true });
    });
  }
  return reply(200, { data: panelData(query, variables.id) });
}, async () => {
  await until(() => started.has("salud") && started.has("servicios"), "faltan lecturas del primer host");
  [...document.querySelectorAll("button")].find((button) => button.textContent === "Comprobar conexión").click();
  await until(() => started.has("conexión"), "no comenzó la prueba de conexión");
  document.querySelector('main a[href="/servidores"]').click();
  const activeCard = () => document.querySelector(`a.server-card[href="/servidores/${hostTwo}"]`);
  await until(activeCard, "no volvió al inventario");
  activeCard().click();
  await until(() => isTitle("Host activo") && h().includes("activo.service"), "no aparecen los datos del host activo");
  assert.deepEqual([...cancelled].sort(), ["conexión", "salud", "servicios"].sort());
  assert.doesNotMatch(h(), /anterior\.service|Conexión confirmada/);
});
console.log("OK: al cambiar de host se cancelan salud, servicios y conexión del host anterior");

let inventoryReads = 0;
await scenario("/servidores", (path, options) => {
  if (path === "/api/auth/me") return reply(200, { user: person });
  const { query, variables } = JSON.parse(options.body);
  if (query.includes("servers")) inventoryReads += 1;
  return reply(200, { data: panelData(query, variables.id) });
}, async (win) => {
  const hostUrl = "/servidores/" + hostOne;
  const card = () => document.querySelector(`a.server-card[href="${hostUrl}"]`);
  await until(card, "no aparece un enlace real al detalle");
  const firstReadCount = inventoryReads;
  card().click();
  await until(() => isTitle("Host anterior"), "no abrió el enlace del servidor");
  assert.equal(win.location.pathname, hostUrl);
  assert.equal(document.querySelector('nav a[aria-current="page"]').getAttribute("href"), "/servidores");
  assert.equal(document.querySelector('main a[href="/servidores"]').textContent, "Volver al inventario");
  win.history.back();
  await until(card, "atrás no volvió al inventario");
  assert.equal(win.location.pathname, "/servidores");
  win.history.forward();
  await until(() => isTitle("Host anterior"), "adelante no volvió al detalle");
  assert.equal(win.location.pathname, hostUrl);
  assert.equal(inventoryReads, firstReadCount);
});
console.log("OK: enlaces, menú activo y atrás/adelante conservan la rama de inventario");

await scenario("/servidores/" + randomUUID(), (path, options) => {
  if (path === "/api/auth/me") return reply(200, { user: person });
  const { query } = JSON.parse(options.body);
  assert.match(query, /servers/);
  return reply(200, { data: { servers: inventory } });
}, async () => {
  await until(() => h().includes("Servidor no disponible"), "el host fuera de inventario no recibió su respuesta de ruta");
  assert.ok(document.querySelector('main a[href="/servidores"]'));
});
console.log("OK: detalle desconocido o fuera del alcance no consulta al host");

await scenario("/ruta-no-existe", (path) => {
  assert.equal(path, "/api/auth/me");
  return reply(200, { user: person });
}, async (win) => {
  await until(() => h().includes("Página no encontrada"), "no se mostró el fallback del router");
  assert.equal(win.location.pathname, "/ruta-no-existe");
  assert.ok(document.querySelector('main a[href="/"]'));
});
console.log("OK: ruta desconocida muestra el fallback sin consultas de otras páginas");

let savedServer;
let attempts = 0;
await scenario("/servidores", (path, options) => {
  if (path === "/api/auth/me") return reply(200, { user: { ...person, role: "admin" } });
  const { query, variables } = JSON.parse(options.body);
  if (query.includes("createServer")) {
    attempts += 1;
    assert.equal(variables.input.location, "azure");
    assert.equal(variables.input.connector, "ssh");
    if (attempts === 1) return reply(200, { errors: [{ message: "No tienes permiso para esta operación", extensions: { code: "FORBIDDEN" } }] });
    savedServer = { ...inventory[0], ...variables.input, id: randomUUID() };
    return reply(200, { data: { createServer: { id: savedServer.id } } });
  }
  return reply(200, { data: { servers: savedServer ? [...inventory, savedServer] : inventory } });
}, async (win) => {
  const add = () => [...document.querySelectorAll("button")].find((button) => button.textContent.includes("Añadir servidor"));
  await until(add, "no apareció el alta de servidor");
  add().click();
  await until(() => document.querySelector("dialog[open]"), "no abrió el alta");
  const dialog = document.querySelector("dialog");
  const where = dialog.querySelector("select");
  where.value = "azure";
  where.dispatchEvent(new win.Event("change", { bubbles: true }));
  for (const [label, value] of [
    ["Nombre visible", "Publicación Azure"], ["IP o nombre DNS", "alta.example.test"], ["Usuario remoto", "fixture"],
    ["Contraseña", randomUUID()], ["Huella SHA-256 del host SSH", "SHA256:fixture"],
  ]) {
    const input = [...dialog.querySelectorAll("label")].find((item) => item.textContent.trim().startsWith(label))?.querySelector("input");
    assert.ok(input, label);
    Object.getOwnPropertyDescriptor(win.HTMLInputElement.prototype, "value").set.call(input, value);
    input.dispatchEvent(new win.Event("input", { bubbles: true }));
  }
  const submit = () => dialog.querySelector("form").dispatchEvent(new win.Event("submit", { bubbles: true, cancelable: true }));
  submit();
  await until(() => dialog.querySelector('[role="alert"]')?.textContent.includes("No tienes permiso"), "no se mostró el error en el formulario");
  assert.equal(where.value, "azure");
  submit();
  await until(() => h().includes("Publicación Azure") && !document.querySelector("dialog"), "el alta aceptada no actualizó el inventario");
  assert.match(document.querySelector(`a[href="/servidores/${savedServer.id}"]`).textContent, /Azure VM/);
  assert.equal(attempts, 2);
});
console.log("OK: alta Azure por SSH, error de permisos visible y etiqueta tras guardar");

const cloudInstance = { id: randomUUID(), connectionId: "fixture", provider: "aws", scopeId: "123456789012",
  resourceId: "i-0123456789abcdef0", name: "Instancia cloud fixture", region: "us-east-1", state: "stopped", os: "linux", syncedAt: new Date().toISOString() };
await scenario("/nube", (path, options) => {
  if (path === "/api/auth/me") return reply(200, { user: person });
  const { query } = JSON.parse(options.body);
  assert.match(query, /cloudInstances/);
  return reply(200, { data: { cloudInstances: [cloudInstance] } });
}, async (win) => {
  await until(() => h().includes("Instancia cloud fixture"), "no se mostró inventario cloud de lectura");
  assert.equal(win.location.pathname, "/nube");
  assert.ok(document.querySelector('nav a[href="/nube"][aria-current="page"]'));
  assert.ok(!h().includes("Descubrir instancias"));
  assert.ok(![...document.querySelectorAll("button")].some((button) => button.textContent === "Solicitar"));
});
console.log("OK: lector cloud abre enlace directo a su inventario sin descubrimiento ni acciones");

let imported = false;
let requested;
await scenario("/nube", (path, options) => {
  if (path === "/api/auth/me") return reply(200, { user: { ...person, role: "admin" } });
  const { query, variables } = JSON.parse(options.body);
  if (query.includes("cloudConnections")) return reply(200, { data: { cloudConnections: [{ id: "fixture", name: "Cuenta fixture", provider: "aws", scopeId: "123456789012", regions: ["us-east-1"] }] } });
  if (query.includes("discoverCloudInstances")) return reply(200, { data: { discoverCloudInstances: [cloudInstance] } });
  if (query.includes("importCloudInstance")) { imported = true; return reply(200, { data: { importCloudInstance: { id: cloudInstance.id } } }); }
  if (query.includes("requestCloudAction")) { requested = variables; return reply(200, { data: { requestCloudAction: { id: randomUUID() } } }); }
  if (query.includes("cloudInstances")) return reply(200, { data: { cloudInstances: imported ? [cloudInstance] : [] } });
  throw Error("Consulta cloud inesperada " + query);
}, async (win) => {
  win.confirm = () => true;
  await until(() => document.querySelector(".cloud-selector select option[value='fixture']"), "faltan perfiles cloud");
  const select = document.querySelector(".cloud-selector select");
  select.value = "fixture";
  select.dispatchEvent(new win.Event("change", { bubbles: true }));
  const button = (text) => [...document.querySelectorAll("button")].find((element) => element.textContent === text);
  button("Descubrir").click();
  await until(() => button("Importar"), "no aparecieron instancias descubiertas");
  button("Importar").click();
  await until(() => button("Solicitar"), "no se actualizó el inventario tras importar");
  button("Solicitar").click();
  await until(() => requested, "no se solicitó la acción cloud");
  assert.deepEqual(requested, { instanceId: cloudInstance.id, action: "start" });
});
console.log("OK: admin descubre, importa y solicita encendido mediante los hooks cloud");

let submittedProfile;
await scenario("/nube", (path, options) => {
  if (path === "/api/auth/me") return reply(200, { user: { ...person, role: "admin" } });
  const { query, variables } = JSON.parse(options.body);
  if (query.includes("cloudConnections")) return reply(200, { data: { cloudConnections: submittedProfile ? [{ id: "ui-fixture", name: submittedProfile.name, provider: "aws", scopeId: submittedProfile.scopeId, regions: submittedProfile.regions }] : [] } });
  if (query.includes("createCloudConnection")) {
    submittedProfile = variables.input;
    return reply(200, { data: { createCloudConnection: { id: "ui-fixture", name: submittedProfile.name, provider: "aws", scopeId: submittedProfile.scopeId, regions: submittedProfile.regions } } });
  }
  if (query.includes("cloudInstances")) return reply(200, { data: { cloudInstances: [] } });
  throw Error("Consulta de formulario inesperada " + query);
}, async (win) => {
  const button = (text) => [...document.querySelectorAll("button")].find((element) => element.textContent === text);
  await until(() => button("Añadir conexión"), "no apareció el botón de alta cloud");
  button("Añadir conexión").click();
  await until(() => document.querySelector("dialog[open]"), "no se abrió el formulario accesible");
  const fields = [...document.querySelectorAll("dialog input")];
  const values = ["Cuenta desde panel", "123456789012", "us-east-1", "FORM_ACCESS", "FORM_SECRET", ""];
  fields.forEach((input, index) => {
    const setter = Object.getOwnPropertyDescriptor(win.HTMLInputElement.prototype, "value").set;
    setter.call(input, values[index]);
    input.dispatchEvent(new win.Event("input", { bubbles: true }));
  });
  document.querySelector("dialog form").dispatchEvent(new win.Event("submit", { bubbles: true, cancelable: true }));
  await until(() => submittedProfile, "el formulario no creó la conexión");
  assert.equal(submittedProfile.authMode, "keys");
  assert.equal(submittedProfile.secretAccessKey, "FORM_SECRET");
  await until(() => !document.querySelector("dialog"), "los campos con secretos siguieron montados");
  assert.equal(document.querySelector(".cloud-selector select").value, "ui-fixture");
});
console.log("OK: formulario añade conexión, la selecciona y retira los campos secretos al guardar");
