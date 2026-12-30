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

const { buildWebDeployPlan } = await import("../dist/services/web-deploy-planner.js");

function service(serviceName, overrides = {}) {
  return {
    service: serviceName,
    unit: serviceName,
    installed: false,
    active: false,
    version: null,
    configTestOk: null,
    configTestMessage: null,
    ...overrides,
  };
}

function plan(overrides = {}) {
  const params = {
    webServer: "auto",
    port: 80,
    serverName: "example.test",
    siteName: "infraops-site",
    documentRoot: "/var/www/infraops-site",
    ...(overrides.params ?? {}),
  };
  return buildWebDeployPlan({
    serverId: "server-1",
    serverName: "infraops",
    os: "linux",
    inventory: {
      supported: true,
      services: overrides.services ?? [
        service("nginx"),
        service("apache2"),
        service("caddy"),
        service("haproxy"),
      ],
      sites: overrides.sites ?? [],
    },
    params,
    documentRootAllowed: overrides.documentRootAllowed ?? true,
    ...(overrides.documentRootReason ? { documentRootReason: overrides.documentRootReason } : {}),
  });
}

test("web deploy plan: recomienda nginx instalado, publica, recarga y verifica", () => {
  const result = plan({
    services: [
      service("nginx", { installed: true, active: true, version: "nginx/1.24.0", configTestOk: true }),
      service("apache2"),
      service("caddy"),
      service("haproxy"),
    ],
    sites: [{ webServer: "nginx", siteName: "default", available: true, enabled: true }],
    params: { siteName: "default", documentRoot: "/var/www/infraops-demo" },
  });
  assert.equal(result.engine, "nginx");
  assert.match(result.engineReason, /activo/);
  assert.equal(result.steps.some((step) => step.id === "install_engine"), false);
  assert.equal(result.steps.some((step) => step.id === "start_engine"), false);
  const publish = result.steps.find((step) => step.id === "publish_content");
  assert.equal(publish.status, "ready");
  assert.equal(publish.tool, "servers.create_web_page");
  assert.equal(publish.params.directory, "/var/www/infraops-demo");
  const enable = result.steps.find((step) => step.id === "enable_site");
  assert.equal(enable.status, "optional");
  const reload = result.steps.find((step) => step.id === "reload_engine");
  assert.equal(reload.status, "ready");
  assert.equal(reload.operationId, "linux.web.service.reload");
  const firewall = result.steps.find((step) => step.id === "open_firewall");
  assert.equal(firewall.status, "optional");
  assert.equal(firewall.params.port, 80);
  assert.equal(result.steps.find((step) => step.id === "verify_service").tool, "servers.network_probe");
});

test("web deploy plan: sin servidor instalado recomienda nginx, instala, publica y guía el vhost", () => {
  const result = plan();
  assert.equal(result.engine, "nginx");
  assert.equal(result.allowlist.allowed, true);
  const install = result.steps.find((step) => step.id === "install_engine");
  assert.equal(install.status, "needed");
  assert.equal(install.operationId, "linux.package.install");
  assert.deepEqual(install.params, { packageName: "nginx" });
  assert.equal(result.steps.find((step) => step.id === "start_engine").operationId, "linux.systemd.unit.set_active");
  const create = result.steps.find((step) => step.id === "create_site");
  assert.equal(create.status, "needed");
  assert.equal(create.operationId, "linux.web.site.create");
  assert.equal(create.filePath, "/etc/nginx/sites-available/infraops-site");
  assert.match(create.configSnippet, /listen 80;/);
  assert.match(create.configSnippet, /root \/var\/www\/infraops-site;/);
  assert.deepEqual(create.params, { webServer: "nginx", siteName: "infraops-site", port: 80, serverName: "example.test", documentRoot: "/var/www/infraops-site" });
  assert.equal(result.steps.find((step) => step.id === "reload_engine").operationId, "linux.web.service.reload");
  assert.equal(result.steps.find((step) => step.id === "verify_service").params.port, 80);
});

test("web deploy plan: apache2 explícito usa plantilla .conf y VirtualHost", () => {
  const result = plan({ params: { webServer: "apache2", port: 8080, siteName: "mi-sitio" } });
  assert.equal(result.engine, "apache2");
  assert.equal(result.steps.find((step) => step.id === "install_engine").params.packageName, "apache2");
  const prepare = result.steps.find((step) => step.id === "prepare_engine");
  assert.equal(prepare.operationId, "linux.web.service.prepare");
  assert.deepEqual(prepare.params, { service: "apache2", port: 8080 });
  assert.equal(prepare.requiredApprovals, 2);
  const create = result.steps.find((step) => step.id === "create_site");
  assert.equal(create.operationId, "linux.web.site.create");
  assert.equal(create.filePath, "/etc/apache2/sites-available/mi-sitio.conf");
  assert.match(create.configSnippet, /<VirtualHost \*:8080>/);
  assert.match(create.configSnippet, /DocumentRoot \/var\/www\/infraops-site/);
});

test("web deploy plan: configuración inválida bloquea y la raíz no permitida bloquea publicación", () => {
  const result = plan({
    services: [
      service("nginx", { installed: true, active: true, configTestOk: false, configTestMessage: "invalid directive" }),
      service("apache2"),
      service("caddy"),
      service("haproxy"),
    ],
    documentRootAllowed: false,
    documentRootReason: "La ruta no está dentro de las raíces permitidas del servidor",
  });
  const fix = result.steps.find((step) => step.id === "fix_config");
  assert.equal(fix.status, "blocked");
  assert.match(fix.reason, /invalid directive/);
  const publish = result.steps.find((step) => step.id === "publish_content");
  assert.equal(publish.status, "blocked");
  assert.match(publish.reason, /raíces permitidas/);
});

test("web deploy plan: caddy y haproxy usan configuración manual y no sitios genéricos", () => {
  const caddyPlan = plan({ params: { webServer: "caddy", serverName: "app.example.test" } });
  assert.equal(caddyPlan.engine, "caddy");
  assert.equal(caddyPlan.steps.some((step) => step.id === "create_site"), false);
  assert.match(caddyPlan.steps.find((step) => step.id === "configure_site").configSnippet, /file_server/);
  const haproxyPlan = plan({ params: { webServer: "haproxy" } });
  assert.equal(haproxyPlan.engine, "haproxy");
  assert.match(haproxyPlan.steps.find((step) => step.id === "configure_site").reason, /no sirve archivos estáticos/);
});
