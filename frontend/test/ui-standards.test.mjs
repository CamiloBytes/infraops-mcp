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
  assert.match(main, /MotionConfig reducedMotion="user"/);
  assert.match(main, /FeedbackProvider/);
  assert.match(provider, /Toaster/);
  assert.match(provider, /AlertDialog/);
  assert.match(modal, /min-h-0 flex-1 overflow-y-auto overscroll-contain/);
  assert.match(modal, /hostFingerprint/);
  assert.match(layout, /mobile-navigation/);
  assert.match(layout, /layoutId=\{`\$\{layoutScope\}-active-nav`\}/);
  assert.match(layout, /useAnimationControls/);
  assert.match(settings, /layoutId="settings-active-tab"/);
});
