import assert from "node:assert/strict";
import { test } from "node:test";

const { parseLinuxTlsListeners } = await import("../dist/connectors/linux-tls.js");

test("TLS Linux: parsea listeners 443/8443/9443 con dirección y proceso", () => {
  const listeners = parseLinuxTlsListeners([
    'LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=123,fd=6))',
    'LISTEN 0 511 [::]:8443 [::]:* users:(("caddy",pid=222,fd=8))',
    'LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("nginx",pid=123,fd=7))',
    "LISTEN 0 128 127.0.0.53%lo:53 0.0.0.0:*",
  ].join("\n"));
  assert.deepEqual(listeners, [
    { address: "0.0.0.0", port: 443, process: "nginx" },
    { address: "[::]", port: 8443, process: "caddy" },
  ]);
  assert.deepEqual(parseLinuxTlsListeners(""), []);
});
