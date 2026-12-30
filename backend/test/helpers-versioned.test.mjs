import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const testDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(testDir, "..", "..");
const sourceDir = resolve(repoRoot, "backend", "src");

function sourceFiles(directory) {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const fullPath = resolve(directory, entry.name);
    if (entry.isDirectory()) return sourceFiles(fullPath);
    return entry.name.endsWith(".ts") ? [fullPath] : [];
  });
}

test("helpers: todos los helpers root invocados por el backend están versionados en installer/helpers", () => {
  const names = new Set();
  for (const file of sourceFiles(sourceDir)) {
    const source = readFileSync(file, "utf8");
    for (const match of source.matchAll(/\/usr\/local\/sbin\/(infraops-[a-z-]+)/g)) names.add(match[1]);
  }
  assert.ok(names.size >= 15, `se esperaban al menos 15 helpers referenciados (encontrados: ${names.size})`);
  for (const name of names) {
    assert.ok(existsSync(resolve(repoRoot, "installer", "helpers", name)), `falta el helper versionado ${name}`);
  }
});
