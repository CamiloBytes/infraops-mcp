import assert from "node:assert/strict";
import { homedir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

delete process.env.INFRAOPS_RUNTIME_DIR;

const { runtimeDirectory } = await import("../dist/runtime/runtime-dir.js");

test("resuelve el directorio por usuario según la plataforma", () => {
  const dir = runtimeDirectory();
  if (process.platform === "win32") {
    const localAppData = process.env.LOCALAPPDATA?.trim() || join(homedir(), "AppData", "Local");
    assert.equal(dir, join(localAppData, "InfraOps"));
  } else {
    const dataHome = process.env.XDG_DATA_HOME?.trim() || join(homedir(), ".local", "share");
    assert.equal(dir, join(dataHome, "infraops"));
  }
});

test("respeta XDG_DATA_HOME en Linux", { skip: process.platform === "win32" || process.platform === "darwin" }, () => {
  process.env.XDG_DATA_HOME = "/custom/data";
  try {
    assert.equal(runtimeDirectory(), join("/custom/data", "infraops"));
  } finally {
    delete process.env.XDG_DATA_HOME;
  }
});
