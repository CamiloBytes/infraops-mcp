import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { config } from "./config.js";

function encryptionKey(): Buffer {
  if (!config.credentialKey) {
    throw new Error("CREDENTIAL_ENCRYPTION_KEY no está configurada; genera una clave AES-256 antes de iniciar el servicio");
  }
  const key = Buffer.from(config.credentialKey, "base64");
  if (key.length !== 32) throw new Error("CREDENTIAL_ENCRYPTION_KEY debe ser base64 de 32 bytes");
  return key;
}

export function validateCredentialEncryptionKey(): void {
  encryptionKey();
}

export function encryptSecret(value: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", encryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  return [iv, cipher.getAuthTag(), encrypted].map((part) => part.toString("base64")).join(".");
}

export function decryptSecret(value: string): string {
  const [ivValue, tagValue, encryptedValue] = value.split(".");
  if (!ivValue || !tagValue || !encryptedValue) throw new Error("Formato de secreto inválido");
  const decipher = createDecipheriv("aes-256-gcm", encryptionKey(), Buffer.from(ivValue, "base64"));
  decipher.setAuthTag(Buffer.from(tagValue, "base64"));
  return Buffer.concat([
    decipher.update(Buffer.from(encryptedValue, "base64")),
    decipher.final(),
  ]).toString("utf8");
}
