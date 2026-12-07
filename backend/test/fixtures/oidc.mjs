import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import session from "express-session";

const [certificatePath, keyPath] = process.argv.slice(2);
const tls = { cert: readFileSync(certificatePath), key: readFileSync(keyPath) };
const clientId = "infraops-fixture";
const clientSecret = randomBytes(24).toString("hex");
const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
const otherKey = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
const keyId = randomUUID();
const encoded = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const digest = (value) => createHash("sha256").update(value).digest("base64url");
const codes = new Map();
let mode = "success";
let discoveryUnavailable = true;
let exchanges = 0;
let jwksReads = 0;

const provider = createServer(tls, async (request, response) => {
  const url = new URL(request.url, issuer);
  const send = (status, body) => {
    response.writeHead(status, { "content-type": "application/json" });
    response.end(JSON.stringify(body));
  };
  if (url.pathname === "/.well-known/openid-configuration") {
    if (discoveryUnavailable) { send(503, { error: "temporarily_unavailable" }); return; }
    send(200, {
      issuer, authorization_endpoint: issuer + "/authorize", token_endpoint: issuer + "/token", jwks_uri: issuer + "/jwks",
      response_types_supported: ["code"], grant_types_supported: ["authorization_code"], subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["RS256"], code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["client_secret_post"],
    });
    return;
  }
  if (url.pathname === "/jwks") {
    jwksReads += 1;
    send(200, { keys: [{ ...keys.publicKey.export({ format: "jwk" }), kid: keyId, alg: "RS256", use: "sig" }] });
    return;
  }
  if (url.pathname === "/authorize") {
    const params = url.searchParams;
    assert.equal(params.get("client_id"), clientId);
    assert.equal(params.get("redirect_uri"), panelUrl + "/auth/oidc/callback");
    assert.equal(params.get("code_challenge_method"), "S256");
    assert.match(params.get("code_challenge") ?? "", /^[A-Za-z0-9_-]{43}$/);
    assert.ok(params.get("state") && params.get("nonce"));
    const code = randomUUID();
    codes.set(code, {
      nonce: params.get("nonce"),
      challenge: mode === "pkce" ? digest(randomUUID()) : params.get("code_challenge"),
      redirect: params.get("redirect_uri"),
    });
    const callback = new URL(params.get("redirect_uri"));
    callback.searchParams.set("code", code);
    callback.searchParams.set("state", mode === "state" ? randomUUID() : params.get("state"));
    response.writeHead(302, { location: callback.href });
    response.end();
    return;
  }
  if (url.pathname === "/token") {
    exchanges += 1;
    let body = "";
    for await (const chunk of request) body += chunk;
    const form = new URLSearchParams(body);
    const code = codes.get(form.get("code"));
    codes.delete(form.get("code"));
    assert.equal(form.get("grant_type"), "authorization_code");
    assert.equal(form.get("client_id"), clientId);
    assert.ok(form.get("client_secret") === clientSecret);
    assert.ok(code && code.redirect === form.get("redirect_uri"));
    const verifierMatches = digest(form.get("code_verifier") ?? "") === code.challenge;
    assert.equal(verifierMatches, mode !== "pkce");
    if (!verifierMatches) { send(400, { error: "invalid_grant" }); return; }
    const now = Math.floor(Date.now() / 1000);
    const header = encoded({ alg: "RS256", kid: keyId });
    const claims = encoded({
      iss: issuer, aud: clientId, sub: "infraops-user", iat: now, exp: now + 60,
      nonce: mode === "nonce" ? randomUUID() : code.nonce, email: "fixture@example.test",
      name: "Usuario de prueba", groups: ["infraops-operator"],
    });
    const input = `${header}.${claims}`;
    const signature = sign("sha256", Buffer.from(input), mode === "signature" ? otherKey : keys.privateKey).toString("base64url");
    send(200, { access_token: randomUUID(), token_type: "Bearer", id_token: `${input}.${signature}` });
    return;
  }
  send(404, { error: "route_not_found" });
}).listen(0, "127.0.0.1");
const panel = createServer(tls).listen(0, "127.0.0.1");
await Promise.all([once(panel, "listening"), once(provider, "listening")]);
const issuer = `https://127.0.0.1:${provider.address().port}`;
const panelUrl = `https://127.0.0.1:${panel.address().port}`;
Object.assign(process.env, {
  NODE_ENV: "production", LOCAL_AUTH_ENABLED: "false",
  SESSION_SECRET: randomBytes(32).toString("hex"), CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
  DATABASE_URL: "postgresql://localhost:5432/infraops_fixture", PUBLIC_URL: panelUrl,
  OIDC_ISSUER_URL: issuer, OIDC_CLIENT_ID: clientId, OIDC_CLIENT_SECRET: clientSecret,
  TLS_CERT_FILE: certificatePath, TLS_KEY_FILE: keyPath,
});
const user = { id: randomUUID(), role: "operator", provider: "oidc", email: "fixture@example.test", displayName: "Usuario de prueba", allowedServerIds: null, permissionOverrides: {} };
let provisioned = 0;
const repository = {
  async findOrCreateOidcUser(claims) {
    assert.deepEqual(claims, { sub: "infraops-user", email: user.email, name: user.displayName, groups: ["infraops-operator"] });
    provisioned += 1;
    return user;
  },
  async getUserById(id) { return id === user.id ? user : null; },
  async addAudit() {},
};
const { createApp } = await import("../../dist/app.js");
panel.on("request", createApp({ repository, registry: {}, sessionStore: new session.MemoryStore() }));

function call(url, cookie) {
  return fetch(url, { redirect: "manual", headers: cookie ? { cookie } : {} });
}
const cookieOf = (response) => response.headers.get("set-cookie").split(";")[0];
const destination = `/servidores/${randomUUID()}?tab=salud`;
async function authorize() {
  const start = await call(panelUrl + "/auth/oidc?returnTo=" + encodeURIComponent(destination));
  assert.equal(start.status, 302);
  const authorizeResponse = await call(start.headers.get("location"));
  return call(authorizeResponse.headers.get("location"), cookieOf(start));
}

try {
  const failedDiscovery = await call(panelUrl + "/auth/oidc");
  assert.equal(failedDiscovery.status, 500);
  discoveryUnavailable = false;
  for (const negative of ["state", "pkce", "nonce", "signature"]) {
    mode = negative;
    const before = exchanges;
    const callback = await authorize();
    assert.equal(callback.status, 302);
    assert.equal(callback.headers.get("location"), "/login?auth=error", negative);
    assert.equal(provisioned, 0);
    assert.equal(exchanges, before + (negative === "state" ? 0 : 1));
  }
  mode = "success";
  const callback = await authorize();
  assert.equal(callback.status, 302);
  assert.equal(callback.headers.get("location"), destination);
  assert.match(callback.headers.get("set-cookie"), /HttpOnly; Secure; SameSite=Lax/);
  assert.ok(jwksReads > 0);
  assert.equal(provisioned, 1);
  const current = await call(panelUrl + "/api/auth/me", cookieOf(callback));
  assert.equal(current.status, 200);
  assert.equal((await current.json()).user.id, user.id);
} finally {
  await Promise.all([panel, provider].map((server) => new Promise((resolve) => server.close(resolve))));
}
