import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const helpersDir = resolve(repoRoot, "installer", "helpers");
const templatePath = resolve(repoRoot, "scripts", "templates", "infraops-bootstrap-helper.sh");
const target = resolve(helpersDir, "infraops-bootstrap-helper");

const names = readdirSync(helpersDir, { withFileTypes: true })
  .filter((entry) => entry.isFile() && entry.name.startsWith("infraops-") && entry.name !== "infraops-bootstrap-helper")
  .map((entry) => entry.name)
  .sort();

function normalizeLf(content) {
  return content.replace(/\r\n/g, "\n");
}

function withManagedHeader(name, content) {
  const lines = normalizeLf(content).split("\n");
  const marker = `# INFRAOPS MANAGED helper=${name}`;
  const transformed = lines[0]?.startsWith("#!")
    ? [lines[0], marker, ...lines.slice(1)].join("\n")
    : [marker, ...lines].join("\n");
  return transformed.endsWith("\n") ? transformed : `${transformed}\n`;
}

const files = names.map((name) => {
  const content = withManagedHeader(name, readFileSync(resolve(helpersDir, name), "utf8"));
  return {
    name,
    content,
    hash: createHash("sha256").update(content).digest("hex"),
  };
});

const hash = createHash("sha256")
  .update(files.map((file) => `${file.name}\n${file.content}`).join("\n"))
  .digest("hex");

const embedded = files
  .map((file) => `  [${file.name}]=${JSON.stringify(Buffer.from(file.content, "utf8").toString("base64"))}`)
  .join("\n");
const shas = files
  .map((file) => `  [${file.name}]="${file.hash}"`)
  .join("\n");
const list = names.map((name) => `"${name}"`).join(" ");

const template = normalizeLf(readFileSync(templatePath, "utf8"));
const helper = template
  .split("@@BUNDLE_HASH@@").join(hash)
  .split("@@HELPERS@@").join(list)
  .split("@@HELPER_B64@@").join(embedded)
  .split("@@HELPER_SHA@@").join(shas);

if (process.argv.includes("--check")) {
  const current = existsSync(target) ? normalizeLf(readFileSync(target, "utf8")) : "";
  if (current !== helper) {
    console.error("infraops-bootstrap-helper está desactualizado; ejecuta scripts/generate-bootstrap-helper.mjs");
    process.exit(1);
  }
  console.log(`bootstrap helper validado (${names.length} helpers, hash ${hash})`);
  process.exit(0);
}

writeFileSync(target, helper, "utf8");
console.log(`generated ${target} with ${names.length} helpers, hash ${hash}`);
