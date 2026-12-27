import { chmodSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { generate } from "selfsigned";
import { ensureRuntimeDirectory } from "./runtime-dir.js";

export interface GeneratedCertificate {
  cert: string;
  key: string;
}

export type SubjectAltName =
  | { type: 2; value: string }
  | { type: 7; ip: string };

/** Genera un certificado autofirmado (PEM) sin depender de OpenSSL externo. */
export async function generateSelfSignedCertificate(commonName: string, altNames: SubjectAltName[]): Promise<GeneratedCertificate> {
  const pems = await generate([{ name: "commonName", value: commonName }], {
    keySize: 2048,
    algorithm: "sha256",
    extensions: [
      { name: "basicConstraints", cA: false },
      { name: "keyUsage", digitalSignature: true, keyEncipherment: true },
      { name: "extKeyUsage", serverAuth: true },
      { name: "subjectAltName", altNames },
    ],
  });
  return { cert: pems.cert, key: pems.private };
}

export interface StoredCertificate {
  certFile: string;
  keyFile: string;
}

/** Guarda el certificado y la clave en el directorio de runtime (clave con 0600). */
export function storeCertificate(cert: string, key: string): StoredCertificate {
  const directory = ensureRuntimeDirectory();
  const certFile = join(directory, "server.crt");
  const keyFile = join(directory, "server.key");
  writeFileSync(certFile, cert, { encoding: "utf8", mode: 0o644 });
  writeFileSync(keyFile, key, { encoding: "utf8", mode: 0o600 });
  chmodSync(keyFile, 0o600);
  return { certFile, keyFile };
}
