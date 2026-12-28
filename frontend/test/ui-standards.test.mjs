import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const sourceRoot = fileURLToPath(new URL("../src", import.meta.url));

function sourceFiles(directory) {
  const files = [];
  for (const entry of readdirSync(directory)) {
    const fullPath = join(directory, entry);
    if (statSync(fullPath).isDirectory()) files.push(...sourceFiles(fullPath));
    else if (/\.(ts|tsx)$/.test(entry)) files.push(fullPath);
  }
  return files;
}

test("la interfaz usa diálogos propios, no alertas nativas del navegador", () => {
  for (const file of sourceFiles(sourceRoot)) {
    const content = readFileSync(file, "utf8");
    assert.doesNotMatch(content, /window\.(alert|confirm|prompt)\s*\(/, file);
  }
});

test("la base global incluye movimiento reducido, notificaciones y campos SSH con scroll estable", () => {
  const main = readFileSync(join(sourceRoot, "main.tsx"), "utf8");
  const provider = readFileSync(join(sourceRoot, "providers", "FeedbackProvider.tsx"), "utf8");
  const modal = readFileSync(join(sourceRoot, "organisms", "ServerFormModal.tsx"), "utf8");
  const layout = readFileSync(join(sourceRoot, "templates", "DashboardLayout.tsx"), "utf8");
  const settings = readFileSync(join(sourceRoot, "routes", "settings.tsx"), "utf8");
  const indicator = readFileSync(join(sourceRoot, "atoms", "SlidingIndicator.tsx"), "utf8");
  assert.match(main, /MotionConfig reducedMotion="user"/);
  assert.match(main, /FeedbackProvider/);
  assert.match(provider, /Toaster/);
  assert.match(provider, /AlertDialog/);
  assert.match(modal, /min-h-0 flex-1 overflow-y-auto overscroll-contain/);
  assert.match(modal, /scrollbar-gutter:stable/);
  assert.match(modal, /hostFingerprint/);
  assert.match(layout, /mobile-navigation/);
  assert.match(layout, /SidebarNav/);
  assert.match(layout, /useSlidingIndicator/);
  assert.match(layout, /useAnimationControls/);
  assert.match(settings, /SlidingIndicator/);
  assert.match(settings, /useSlidingIndicator/);
  assert.match(indicator, /x: indicator\.left/);
  assert.match(indicator, /width: indicator\.width/);
});

test("el formulario de operaciones controladas se genera desde paramsSchema del catálogo", () => {
  const operations = readFileSync(join(sourceRoot, "organisms", "ServerOperations.tsx"), "utf8");
  const presentation = readFileSync(join(sourceRoot, "operations.ts"), "utf8");
  const details = readFileSync(join(sourceRoot, "pages", "ServerDetailsPage.tsx"), "utf8");
  assert.match(presentation, /paramsSchema/);
  assert.match(operations, /operationFormFields/);
  assert.match(operations, /buildOperationParams/);
  assert.match(operations, /\/api\/operations\/catalog/);
  assert.match(operations, /\/api\/operations\/preview/);
  assert.match(operations, /Vista previa/);
  assert.match(operations, /\/api\/operations/);
  assert.match(operations, /useFeedback/);
  assert.match(details, /<ServerOperations/);
  assert.match(details, /<ServerOperationsHistory/);
});

test("las operaciones comparten presentación, acciones y carga de datos en el frontend", () => {
  const module = readFileSync(join(sourceRoot, "operations.ts"), "utf8");
  const dashboard = readFileSync(join(sourceRoot, "pages", "DashboardPages.tsx"), "utf8");
  const history = readFileSync(join(sourceRoot, "pages", "OperationsHistoryPage.tsx"), "utf8");
  const windows = readFileSync(join(sourceRoot, "pages", "OperationWindowsPage.tsx"), "utf8");
  const approvals = readFileSync(join(sourceRoot, "hooks", "useApprovals.ts"), "utf8");
  const resource = readFileSync(join(sourceRoot, "hooks", "usePanelResource.ts"), "utf8");
  assert.match(module, /interpretOperation/);
  assert.match(module, /operationActions/);
  assert.match(module, /operationFormFields/);
  assert.match(module, /buildOperationParams/);
  assert.match(module, /runConfirmedMutation/);
  assert.match(dashboard, /interpretOperation/);
  assert.match(dashboard, /operationActions/);
  assert.match(dashboard, /operationApprovalProgress/);
  assert.match(dashboard, /aprobación parcial/);
  assert.match(approvals, /requiredApprovals/);
  assert.match(approvals, /approvalCount/);
  assert.match(approvals, /approverIds/);
  assert.match(approvals, /Falta 1 aprobación/);
  assert.match(history, /usePanelResource/);
  assert.match(history, /interpretOperation/);
  assert.match(windows, /usePanelResource/);
  assert.match(approvals, /runConfirmedMutation/);
  assert.match(resource, /AbortController/);
  assert.match(resource, /UNAUTHENTICATED/);
});

test("la configuración permite administrar ventanas de mantenimiento y congelamiento", () => {
  const page = readFileSync(join(sourceRoot, "pages", "OperationWindowsPage.tsx"), "utf8");
  const settings = readFileSync(join(sourceRoot, "routes", "settings.tsx"), "utf8");
  const router = readFileSync(join(sourceRoot, "routes", "Router.tsx"), "utf8");
  assert.match(page, /\/api\/operations\/windows/);
  assert.match(page, /datetime-local/);
  assert.match(page, /Congelamiento/);
  assert.match(page, /Mantenimiento/);
  assert.match(settings, /Ventanas de operación/);
  assert.match(router, /OperationWindowsRoute/);
});

test("el panel incluye historial de trabajos con intentos y detalle de cola", () => {
  const page = readFileSync(join(sourceRoot, "pages", "OperationsHistoryPage.tsx"), "utf8");
  const router = readFileSync(join(sourceRoot, "routes", "Router.tsx"), "utf8");
  assert.match(page, /\/api\/operations/);
  assert.match(page, /attempts/);
  assert.match(page, /lastError/);
  assert.match(page, /Ver detalle/);
  assert.match(page, /Parámetros/);
  assert.match(page, /Evidencia/);
  assert.match(page, /parseOperationParams/);
  assert.match(router, /OperationsHistoryPage/);
  assert.match(router, /\/trabajos/);
});

test("el detalle de servidor muestra historial de cambios con evidencia", () => {
  const history = readFileSync(join(sourceRoot, "organisms", "ServerHistory.tsx"), "utf8");
  assert.match(history, /\/api\/operations/);
  assert.match(history, /Historial de cambios/);
  assert.match(history, /Evidencia/);
  assert.match(history, /operationAuditRef/);
});

test("el detalle de servidor permite publicar una página web en una carpeta permitida", () => {
  const details = readFileSync(join(sourceRoot, "pages", "ServerDetailsPage.tsx"), "utf8");
  const publisher = readFileSync(join(sourceRoot, "organisms", "WebPagePublisher.tsx"), "utf8");
  assert.match(details, /<WebPagePublisher/);
  assert.match(publisher, /\/api\/servers\/\$\{server\.id\}\/web-roots/);
  assert.match(publisher, /"iis-web-pages"/);
  assert.match(publisher, /"web-pages"/);
  assert.match(publisher, /\/api\/servers\/\$\{server\.id\}\/iis-publish-targets/);
  assert.match(publisher, /\/api\/servers\/\$\{server\.id\}\/\$\{endpoint\}/);
  assert.match(publisher, /Sitio \/ aplicación \/ directorio virtual IIS/);
  assert.match(publisher, /Carpeta permitida/);
  assert.match(publisher, /Subcarpeta/);
  assert.match(publisher, /Publicar página web/);
});

test("usuarios y roles permite crear usuarios locales para probar aprobaciones", () => {
  const dashboard = readFileSync(join(sourceRoot, "pages", "DashboardPages.tsx"), "utf8");
  const table = readFileSync(join(sourceRoot, "organisms", "UserPolicyTable.tsx"), "utf8");
  const hook = readFileSync(join(sourceRoot, "hooks", "useUserPolicies.ts"), "utf8");
  const panel = readFileSync(join(sourceRoot, "routes", "panel.tsx"), "utf8");
  assert.match(dashboard, /CreateLocalUserForm/);
  assert.match(dashboard, /Agregar usuario local/);
  assert.match(dashboard, /createUser/);
  assert.match(table, /Crear usuario local/);
  assert.match(table, /Confirmar contraseña/);
  assert.match(table, /allServers/);
  assert.match(hook, /\/api\/settings\/users/);
  assert.match(hook, /createUser/);
  assert.match(panel, /createUser=\{users\.createUser\}/);
});
