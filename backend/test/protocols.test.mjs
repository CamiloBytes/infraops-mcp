import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";
import ssh2 from "ssh2";
import { SshConnector } from "../dist/connectors/ssh-connector.js";

test("SSH verifica la huella y usa una lectura acotada", { timeout: 15_000 }, async () => {
  const { Server, utils } = ssh2;
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const hostKey = privateKey.export({ type: "pkcs1", format: "pem" });
  const parsed = utils.parseKey(hostKey);
  if (parsed instanceof Error || Array.isArray(parsed)) throw new Error("No se pudo preparar la llave SSH de prueba");
  const hostFingerprint = `SHA256:${createHash("sha256").update(parsed.getPublicSSH()).digest("base64").replace(/=+$/, "")}`;
  const password = randomBytes(24).toString("hex");
  const clients = new Set();
  const commands = [];
  let authentications = 0;
  let oversized = false;
  const ssh = new Server({ hostKeys: [hostKey] }, (client) => {
    clients.add(client);
    client.on("close", () => clients.delete(client));
    client.on("error", () => undefined);
    client.on("authentication", (context) => {
      if (context.method === "password" && context.username === "fixture" && context.password === password) {
        authentications += 1;
        context.accept();
      } else {
        context.reject(["password"]);
      }
    });
    client.on("ready", () => {
      client.on("session", (accept) => {
        accept().on("exec", (accept, reject, { command }) => {
          const normalized = command.replace(/^export PATH=\/usr\/local\/sbin:\/usr\/local\/bin:\/usr\/sbin:\/usr\/bin:\/sbin:\/bin\$\{PATH:\+\:\$PATH\}; /, "");
          commands.push(normalized);
          if (normalized !== "hostname") { reject(); return; }
          const stream = accept();
          if (oversized) stream.write("a".repeat(64 * 1024 + 1));
          else stream.write("infraops-fixture\n");
          stream.exit(0);
          stream.end();
        });
      });
    });
  });
  ssh.listen(0, "127.0.0.1");
  await once(ssh, "listening");
  try {
    const server = { host: "127.0.0.1", port: ssh.address().port };
    const credentials = { username: "fixture", password, hostFingerprint };
    const connector = new SshConnector();
    await connector.checkConnection(server, credentials);
    assert.deepEqual(commands, ["hostname"]);
    assert.equal(authentications, 1);
    const incorrect = `SHA256:${randomBytes(32).toString("base64").replace(/=+$/, "")}`;
    await assert.rejects(connector.checkConnection(server, { ...credentials, hostFingerprint: incorrect }));
    assert.equal(authentications, 1);
    assert.deepEqual(commands, ["hostname"]);
    oversized = true;
    await assert.rejects(connector.checkConnection(server, credentials), /superó el tamaño/);
  } finally {
    for (const client of clients) client.end();
    await new Promise((resolve) => ssh.close(resolve));
  }
});

test("SSH rechaza keyboard-interactive/2FA sin responder desafíos", { timeout: 15_000 }, async () => {
  const { Server, utils } = ssh2;
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const hostKey = privateKey.export({ type: "pkcs1", format: "pem" });
  const parsed = utils.parseKey(hostKey);
  if (parsed instanceof Error || Array.isArray(parsed)) throw new Error("No se pudo preparar la llave SSH de prueba");
  const hostFingerprint = `SHA256:${createHash("sha256").update(parsed.getPublicSSH()).digest("base64").replace(/=+$/, "")}`;
  const clients = new Set();
  const authenticationMethods = [];
  const ssh = new Server({ hostKeys: [hostKey] }, (client) => {
    clients.add(client);
    client.on("close", () => clients.delete(client));
    client.on("error", () => undefined);
    client.on("authentication", (context) => {
      authenticationMethods.push(context.method);
      context.reject(["keyboard-interactive"]);
    });
  });
  ssh.listen(0, "127.0.0.1");
  await once(ssh, "listening");
  try {
    const connector = new SshConnector();
    await assert.rejects(
      connector.checkConnection(
        { host: "127.0.0.1", port: ssh.address().port },
        { username: "fixture", password: "fixture", hostFingerprint },
      ),
      /keyboard-interactive\/2FA.*no está soportado/,
    );
    assert.deepEqual(authenticationMethods, ["password"]);
  } finally {
    for (const client of clients) client.end();
    await new Promise((resolve) => ssh.close(resolve));
  }
});

test("OIDC valida PKCE, state, nonce y la firma a través de HTTPS", { timeout: 20_000 }, async () => {
  const temporary = mkdtempSync(join(tmpdir(), "infraops-oidc-"));
  const certPath = join(temporary, "cert.pem");
  const keyPath = join(temporary, "key.pem");
  try {
    execFileSync(process.env.OPENSSL_BIN ?? "openssl", [
      "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", keyPath, "-out", certPath,
      "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
    ], { stdio: "ignore", windowsHide: true, timeout: 10_000 });
    await promisify(execFile)(process.execPath, [join(import.meta.dirname, "fixtures/oidc.mjs"), certPath, keyPath], {
      env: { ...process.env, NODE_EXTRA_CA_CERTS: certPath }, windowsHide: true, timeout: 15_000,
    });
  } finally {
    rmSync(temporary, { recursive: true, force: true, maxRetries: 4 });
  }
});
