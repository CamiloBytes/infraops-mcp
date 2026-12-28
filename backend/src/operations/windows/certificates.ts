import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const windowsCertificateThumbprintSchema = z.string().trim().max(64, "La huella del certificado no es válida.")
  .refine(
    (value) => /^[0-9A-Fa-f]{40}$/.test(value.replace(/[\s:]/g, "")),
    "La huella debe ser SHA-1 de 40 caracteres hexadecimales.",
  );

const windowsCertificateImportSchema = z.object({
  thumbprint: windowsCertificateThumbprintSchema,
  pfxBase64: z.string()
    .min(100, "El PFX en base64 no es válido.")
    .max(200_000, "El PFX excede el tamaño permitido.")
    .regex(/^[A-Za-z0-9+/=\s]+$/, "El PFX debe estar en base64 válido.")
    .meta({ writeOnly: true, format: "password" }),
  password: z.string()
    .min(1, "Indica la contraseña del PFX.")
    .max(128, "La contraseña del PFX no puede superar 128 caracteres.")
    .regex(/^[^\u0000-\u001f\u007f]+$/, "La contraseña del PFX contiene caracteres no permitidos.")
    .meta({ writeOnly: true, format: "password" }),
}).strict();

const windowsCertificateDeleteSchema = z.object({
  thumbprint: windowsCertificateThumbprintSchema,
}).strict();

function normalizeThumbprint(params: Record<string, unknown>): Record<string, unknown> {
  return {
    ...params,
    thumbprint: typeof params.thumbprint === "string"
      ? params.thumbprint.replace(/[\s:]/g, "").toUpperCase()
      : params.thumbprint,
  };
}

export const windowsCertificateOperations = [
  defineOperation({
    id: "windows.certificate.import",
    version: 1,
    title: "Importar certificado PFX en LocalMachine\\My",
    description: "Importa un certificado PFX (base64) en el almacén LocalMachine\\My validando la huella esperada. El PFX y su contraseña se cifran en reposo y nunca se muestran; si falla la verificación, elimina el certificado importado. Requiere aprobación crítica.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 60_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: windowsCertificateImportSchema,
    secretParams: ["pfxBase64", "password"],
    warnings: ["Verifica la huella y el almacén antes de importar; el PFX y su contraseña no se registran."],
    examples: [{ thumbprint: "A".repeat(40), pfxBase64: "A".repeat(100), password: "ExamplePassw0rd!" }],
    summarize: (params: { thumbprint: string }) => `Importar certificado con huella ${params.thumbprint} en LocalMachine\\My`,
    connectorCapability: "windows.certificate",
    normalizeParams: normalizeThumbprint,
    async readState({ connector, server, credentials, params }) {
      const thumbprint = String(params.thumbprint);
      const state = await connector.getWindowsCertificateState(server, credentials, thumbprint);
      return {
        value: state.exists ? "present" : "absent",
        target: `certificate:LocalMachine\\My:${thumbprint}`,
        snapshot: state,
      };
    },
    requestedValue: () => "present",
    validateState(state) {
      if (state.value !== "absent") failPrecondition("Ya existe un certificado con esa huella en LocalMachine\\My");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const thumbprint = String(params.thumbprint);
      if (options.revert) {
        await connector.removeWindowsCertificate(server, credentials, thumbprint);
        return;
      }
      await connector.importWindowsCertificate(server, credentials, {
        thumbprint,
        pfxBase64: String(params.pfxBase64),
        password: String(params.password),
      });
    },
  }),
  defineOperation({
    id: "windows.certificate.delete",
    version: 1,
    title: "Eliminar certificado de LocalMachine\\My",
    description: "Elimina un certificado del almacén LocalMachine\\My por huella SHA-1. La eliminación no es reversible: puede perder la clave privada asociada. Requiere aprobación crítica.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: windowsCertificateDeleteSchema,
    warnings: ["La eliminación del certificado no es reversible y puede borrar la clave privada asociada."],
    examples: [{ thumbprint: "A".repeat(40) }],
    summarize: (params: { thumbprint: string }) => `Eliminar certificado con huella ${params.thumbprint} de LocalMachine\\My`,
    connectorCapability: "windows.certificate",
    normalizeParams: normalizeThumbprint,
    async readState({ connector, server, credentials, params }) {
      const thumbprint = String(params.thumbprint);
      const state = await connector.getWindowsCertificateState(server, credentials, thumbprint);
      return {
        value: state.exists ? "present" : "absent",
        target: `certificate:LocalMachine\\My:${thumbprint}`,
        snapshot: state,
      };
    },
    requestedValue: () => "absent",
    validateState(state) {
      if (state.value !== "present") failPrecondition("El certificado no existe en LocalMachine\\My");
    },
    async apply({ connector, server, credentials, params }) {
      await connector.removeWindowsCertificate(server, credentials, String(params.thumbprint));
    },
  }),
];
