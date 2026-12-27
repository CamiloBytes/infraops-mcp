import { z } from "zod";

export const loginSchema = z.object({
  email: z.email("Escribe un correo válido."),
  password: z.string().min(1, "Escribe tu contraseña."),
});

export type LoginValues = z.infer<typeof loginSchema>;

export const serverSchema = z.object({
  id: z.string().optional(),
  name: z.string().trim().min(1, "Escribe un nombre.").max(100),
  host: z.string().trim().min(1, "Escribe una IP o un DNS.").max(253),
  location: z.enum(["on_premise", "aws", "azure"]),
  os: z.enum(["linux", "windows"]),
  connector: z.enum(["ssh", "winrm"]),
  port: z.number().int().min(1).max(65535),
  username: z.string().trim().min(1, "Escribe el usuario remoto."),
  password: z.string(),
  privateKey: z.string(),
  passphrase: z.string(),
  hostFingerprint: z.string(),
  tags: z.string(),
}).superRefine((form, context) => {
  if (!form.password && !form.privateKey) context.addIssue({ code: "custom", path: ["password"], message: "Introduce una contraseña o llave privada." });
  if (form.connector === "ssh" && !form.hostFingerprint.trim()) context.addIssue({ code: "custom", path: ["hostFingerprint"], message: "Escribe la huella SSH." });
  if (form.connector === "winrm" && !form.password) context.addIssue({ code: "custom", path: ["password"], message: "WinRM requiere contraseña." });
});

export type ServerForm = z.infer<typeof serverSchema>;
export const emptyForm: ServerForm = {
  name: "", host: "", location: "on_premise", os: "linux", connector: "ssh", port: 22,
  username: "", password: "", privateKey: "", passphrase: "", hostFingerprint: "", tags: "",
};

export const cloudConnectionSchema = z.object({
  name: z.string().trim().min(1, "Escribe un nombre.").max(100),
  provider: z.enum(["aws", "azure"]),
  scopeId: z.string().trim().min(1, "Escribe la cuenta o suscripción."),
  regionsText: z.string().trim().min(1, "Escribe al menos una región."),
  authMode: z.enum(["keys", "runtime", "profile", "secret", "managed", "workload", "cli"]),
  accessKeyId: z.string().optional(),
  secretAccessKey: z.string().optional(),
  sessionToken: z.string().optional(),
  profile: z.string().optional(),
  tenantId: z.string().optional(),
  clientId: z.string().optional(),
  clientSecret: z.string().optional(),
}).superRefine((form, context) => {
  if (form.provider === "aws" && !/^\d{12}$/.test(form.scopeId)) context.addIssue({ code: "custom", path: ["scopeId"], message: "La cuenta AWS debe tener 12 dígitos." });
  if (form.authMode === "keys" && (!form.accessKeyId || !form.secretAccessKey)) context.addIssue({ code: "custom", path: ["accessKeyId"], message: "Escribe ambas claves AWS." });
  if (form.authMode === "profile" && !form.profile) context.addIssue({ code: "custom", path: ["profile"], message: "Escribe el perfil AWS." });
  if (form.authMode === "secret" && (!form.tenantId || !form.clientId || !form.clientSecret)) context.addIssue({ code: "custom", path: ["tenantId"], message: "Completa la aplicación Azure." });
});

export type CloudConnectionFormValues = z.input<typeof cloudConnectionSchema>;
export type CloudConnectionFormField = Exclude<keyof CloudConnectionFormValues, "provider" | "authMode">;

export const emptyCloudConnectionForm: CloudConnectionFormValues = {
  name: "", provider: "aws", scopeId: "", regionsText: "", authMode: "keys",
};

export type ParsedFileRoots = { roots: string[] } | { error: string };

export function parseFileRootsText(text: string, os: "linux" | "windows"): ParsedFileRoots {
  const entries = text.split(/\r?\n/).map((entry) => entry.trim()).filter(Boolean);
  if (entries.length > 20) return { error: "Puedes configurar como máximo 20 raíces permitidas." };
  const roots: string[] = [];
  for (const entry of entries) {
    if (entry.length < 2 || entry.length > 256 || /[\u0000-\u001f\u007f]/.test(entry)) {
      return { error: "Cada ruta debe tener entre 2 y 256 caracteres y no incluir caracteres de control." };
    }
    if (os === "linux") {
      if (!entry.startsWith("/") || entry.split("/").some((segment) => segment === "." || segment === "..")) {
        return { error: "Usa rutas absolutas de Linux que empiecen por / y no contengan . ni .." };
      }
      const normalized = entry.replace(/\/+$/, "");
      if (!normalized) return { error: "No se permite / como raíz permitida." };
      roots.push(normalized);
    } else {
      if (!/^[A-Za-z]:[\\/]/.test(entry) || entry.split(/[\\/]/).some((segment) => segment === "." || segment === "..")) {
        return { error: "Usa rutas absolutas de Windows como C:\\Carpeta y no incluyas . ni .." };
      }
      const normalized = entry.replace(/\//g, "\\").replace(/\\+$/, "");
      if (!/^[A-Za-z]:\\.+$/.test(normalized)) return { error: "No se permite la raíz de una unidad; indica una carpeta." };
      roots.push(normalized);
    }
  }
  return { roots: [...new Set(roots)] };
}
