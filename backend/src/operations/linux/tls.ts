import { createHash } from "node:crypto";
import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const tlsCertSchema = z.object({
  name: z.string().trim().regex(/^[a-z0-9][a-z0-9_-]{0,47}$/, "El nombre TLS debe usar minúsculas, números, guion o guion bajo."),
  certificate: z.string().min(1).max(20000).refine((value) => value.includes("-----BEGIN CERTIFICATE-----") && value.includes("-----END CERTIFICATE-----"), "El certificado debe estar en formato PEM."),
  privateKey: z.string().min(1).max(20000).refine((value) => /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(value) && value.includes("-----END"), "La clave privada debe estar en formato PEM.")
    .meta({ writeOnly: true, format: "password" }),
}).strict();

type TlsParams = { name: string; certificate: string; privateKey: string };

export const linuxTlsOperations = [
  defineOperation({
    id: "linux.tls.certificate.set",
    version: 1,
    title: "Desplegar certificado y clave TLS gestionados",
    description: "Sube certificado y clave privada por SFTP a temporales 0600, valida PEM/coincidencia de clave con openssl mediante el helper root, instala /etc/ssl/infraops/<nombre>.crt (0644) y .key (0600) con backup y rollback. La clave privada se cifra en reposo y nunca queda en el plan ni en la auditoría.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: true,
    schema: tlsCertSchema,
    summarize: (params: TlsParams) => `Desplegar certificado TLS gestionado ${params.name}`,
    connectorCapability: "linux.tls",
    secretParams: ["privateKey"],
    examples: [{ name: "web_demo", certificate: "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----", privateKey: "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----" }],
    warnings: [
      "La clave privada se transmite por SFTP y se cifra en reposo; no se muestra en planes, resultados ni auditoría.",
      "El certificado y la clave deben coincidir y estar vigentes; el despliegue no modifica automáticamente los vhosts.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxTlsCertificateState(server, credentials, String(params.name));
      const expected = createHash("sha256").update(String(params.certificate), "utf8").digest("hex");
      return {
        value: state.present && state.sha256 ? state.sha256 : "absent",
        target: `tls_cert:${params.name}`,
        snapshot: { available: state.available, present: state.present, expectedSha256: expected, previousSha256: state.sha256 },
      };
    },
    requestedValue: (params) => createHash("sha256").update(String(params.certificate), "utf8").digest("hex"),
    validateState(state) {
      const snapshot = state.snapshot as { available?: boolean; expectedSha256?: string } | undefined;
      if (snapshot?.available !== true) failPrecondition("openssl/helper TLS no están disponibles en el servidor");
      if (state.value === snapshot.expectedSha256) failPrecondition("El certificado TLS ya está desplegado con ese contenido");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) {
        await connector.restoreLinuxTlsCertificate(server, credentials, String(params.name));
        return;
      }
      await connector.deployLinuxTlsCertificate(server, credentials, String(params.name), String(params.certificate), String(params.privateKey));
    },
    resultExtras(state) {
      return { tlsCertificateState: state.value === "absent" ? "absent" : "present", tlsCertificatePath: `/etc/ssl/infraops/${state.target.replace(/^tls_cert:/, "")}.crt` };
    },
  }),
];
