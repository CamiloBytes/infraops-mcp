import { z } from "zod";
import { roles } from "@infraops/contracts";
import { adminCommandIds } from "../interfaces/server-connector.js";

const noControlChars = (value: string) => !/[\u0000-\u001f\u007f]/.test(value);

export const uuidSchema = z.uuid();
export const serverIdSchema = z.string().uuid("Identificador de servidor no válido");
export const operationRequestIdSchema = z.string().uuid("Identificador de solicitud no válido");
export const serviceActionSchema = z.enum(["start", "stop", "restart"], { message: "La acción no está permitida" });
export const serviceNameSchema = z.string().regex(/^[a-zA-Z0-9_.@:-]{1,128}$/, "El nombre del servicio no es válido");
export const adminCommandIdSchema = z.enum(adminCommandIds);

export const justificationSchema = z.string().trim()
  .min(1, "La justificación es obligatoria")
  .max(500, "La justificación no puede superar 500 caracteres");
export const ticketSchema = z.string().trim()
  .min(1, "El ticket es obligatorio")
  .max(100, "El ticket no puede superar 100 caracteres")
  .regex(/^[A-Za-z0-9_.\/-]+$/, "El ticket contiene caracteres no permitidos");
export const operationParamsSchema = z.record(z.string(), z.unknown());

export const approvedPowerShellRunFields = {
  scriptId: z.string().trim().min(1, "El script aprobado es obligatorio.").max(80, "El identificador del script no es válido."),
  params: z.record(z.string(), z.unknown()).optional(),
};
export const approvedPowerShellRunSchema = z.object(approvedPowerShellRunFields).strict();

export const localUserCreateSchema = z.object({
  email: z.string().trim().toLowerCase()
    .min(1, "El correo electrónico es obligatorio.")
    .max(254, "El correo electrónico no puede superar 254 caracteres.")
    .email("El correo electrónico no es válido."),
  displayName: z.string().trim()
    .min(2, "El nombre debe tener al menos 2 caracteres.")
    .max(80, "El nombre no puede superar 80 caracteres.")
    .regex(/^[^\u0000-\u001f\u007f]+$/, "El nombre contiene caracteres no permitidos."),
  role: z.enum(roles, { message: "El rol no es válido." }),
  password: z.string()
    .min(12, "La contraseña debe tener al menos 12 caracteres.")
    .max(128, "La contraseña no puede superar 128 caracteres.")
    .regex(/^[\x20-\x7E]+$/, "La contraseña solo puede usar caracteres ASCII imprimibles."),
  allowedServerIds: z.array(z.string().uuid("Identificador de servidor no válido."))
    .max(200, "El alcance no puede superar 200 servidores.")
    .nullable()
    .optional(),
}).strict();

export const operationRequestFields = {
  operationId: z.string().trim().min(1).max(120),
  serverId: serverIdSchema,
  params: operationParamsSchema.optional(),
  justification: justificationSchema,
  ticket: ticketSchema,
  breakGlass: z.boolean().optional(),
};
export const operationRequestSchema = z.object(operationRequestFields);
export const operationPreviewFields = {
  operationId: operationRequestFields.operationId,
  serverId: operationRequestFields.serverId,
  params: operationRequestFields.params,
  breakGlass: operationRequestFields.breakGlass,
};
export const operationPreviewSchema = z.object(operationPreviewFields);

export const operationWindowInputSchema = z.object({
  name: z.string().trim()
    .min(1, "El nombre de la ventana es obligatorio y no puede superar 120 caracteres")
    .max(120, "El nombre de la ventana es obligatorio y no puede superar 120 caracteres"),
  kind: z.enum(["maintenance", "freeze"], { message: "El tipo de ventana no es válido" }),
  serverId: serverIdSchema.nullable().optional(),
  startsAt: z.string().trim().min(1).max(64),
  endsAt: z.string().trim().min(1).max(64),
});

export const diagnosticPortSchema = z.number().int("El puerto debe ser un número entero entre 1 y 65535").min(1, "El puerto debe ser un número entero entre 1 y 65535").max(65535, "El puerto debe ser un número entero entre 1 y 65535");
export const diagnosticProcessSchema = z.object({
  limit: z.number().int("El límite de procesos debe ser un entero entre 1 y 100").min(1, "El límite de procesos debe ser un entero entre 1 y 100").max(100, "El límite de procesos debe ser un entero entre 1 y 100").optional(),
  sortBy: z.enum(["cpu", "memory"], "El criterio de orden de procesos debe ser cpu o memory").optional(),
  filter: z.string().trim().max(100, "El filtro de procesos no es válido").refine(noControlChars, "El filtro de procesos no es válido").optional(),
}).strict();

export const logLevelSchema = z.enum(["debug", "info", "warning", "error", "critical"], "El nivel de log no es válido");
export const isoDateSchema = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/, "La fecha debe estar en formato ISO 8601 con zona horaria").refine((value) => !Number.isNaN(Date.parse(value)), "La fecha no es válida");
export const diagnosticLogSchema = z.object({
  lines: z.number().int("El número de líneas debe ser un entero entre 1 y 200").min(1, "El número de líneas debe ser un entero entre 1 y 200").max(200, "El número de líneas debe ser un entero entre 1 y 200").optional(),
  unit: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,127}$/, "La unidad de servicio no es válida").optional(),
  path: z.string().min(1, "El archivo de log no es válido").max(256, "El archivo de log no es válido").optional(),
  logName: z.string().min(1, "El registro de eventos no es válido").max(100, "El registro de eventos no es válido").optional(),
  level: logLevelSchema.optional(),
  since: isoDateSchema.optional(),
}).strict();
export const searchLogsSchema = diagnosticLogSchema.extend({
  pattern: z.string().min(1, "El patrón de búsqueda es obligatorio").max(100, "El patrón de búsqueda es demasiado largo").refine(noControlChars, "El patrón de búsqueda no es válido"),
  maxMatches: z.number().int("El número de coincidencias debe estar entre 1 y 100").min(1, "El número de coincidencias debe estar entre 1 y 100").max(100, "El número de coincidencias debe estar entre 1 y 100").optional(),
});

export const pathInputSchema = z.string().min(1, "La ruta es obligatoria").max(4096, "La ruta es demasiado larga");
export const inventoryLimitSchema = z.number().int("El límite debe estar entre 1 y 200").min(1, "El límite debe estar entre 1 y 200").max(200, "El límite debe estar entre 1 y 200").optional();
export const fileDirectorySchema = z.object({
  path: pathInputSchema,
  limit: inventoryLimitSchema,
}).strict();
export const fileSearchSchema = z.object({
  path: pathInputSchema,
  pattern: z.string().min(1, "El patrón es obligatorio").max(100, "El patrón es demasiado largo").refine(noControlChars, "El patrón no es válido"),
  limit: inventoryLimitSchema,
}).strict();

export const shareNameSchema = z.string().regex(/^[A-Za-z0-9._-]{1,80}$/, "El nombre del recurso compartido no es válido");
export const ownerSchema = z.string().regex(/^[A-Za-z0-9 ._\\@-]{1,128}$/, "El propietario no es válido");
export const groupSchema = z.string().regex(/^[A-Za-z0-9_.-]{1,64}$/, "El grupo no es válido");
export const modeSchema = z.string().regex(/^[0-7]{3,4}$/, "El modo debe ser octal de 3 o 4 dígitos");
export const principalSchema = z.string().regex(/^[A-Za-z0-9 ._\\@-]{1,128}$/, "El principal no es válido");
export const accessSchema = z.enum(["read", "modify", "full"], "El acceso no es válido");
export const aclEntrySchema = z.object({
  principal: principalSchema,
  rights: z.enum(["read", "modify", "full"], "Los derechos de la ACL no son válidos"),
  access: z.enum(["allow", "deny"], "El tipo de acceso de la ACL no es válido"),
}).strict();
export const fileContentSchema = z.string().max(32000, "El contenido no puede superar 32000 caracteres")
  .refine((value) => !value.includes("\u0000"), "El contenido no puede incluir caracteres nulos");
export const webPageFileNameSchema = z.string().trim().min(1, "El nombre del archivo es obligatorio.").max(128, "El nombre del archivo no puede superar 128 caracteres.")
  .regex(/^(?!\.)[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.(?:html?|htm)$/i, "El archivo debe ser .html o .htm y no puede contener rutas.");
export const webPageHtmlSchema = z.string().min(1, "El contenido HTML es obligatorio.").max(32000, "El contenido HTML no puede superar 32000 caracteres.")
  .refine((value) => !value.includes("\u0000"), "El contenido HTML no puede incluir caracteres nulos");
export const webPageCreateSchema = z.object({
  directory: pathInputSchema,
  fileName: webPageFileNameSchema.default("index.html"),
  html: webPageHtmlSchema,
  overwrite: z.boolean().optional(),
}).strict();
export const webPageSubfolderSchema = z.string().trim().max(500, "La subcarpeta no puede superar 500 caracteres.")
  .refine((value) => value.length === 0 || (!/[\u0000-\u001f\u007f]/.test(value) && !value.split(/[\\/]+/).some((segment) => segment === "." || segment === "..")), "La subcarpeta no es válida");
export const iisSiteNameSchema = z.string().trim().min(1, "El sitio IIS es obligatorio.").max(200, "El nombre del sitio IIS no puede superar 200 caracteres.")
  .refine((value) => !/[\u0000-\u001f\u007f]/.test(value), "El nombre del sitio IIS contiene caracteres no permitidos.");
export const iisTargetPathSchema = z.string().trim().min(1, "La ruta IIS es obligatoria.").max(500, "La ruta IIS no puede superar 500 caracteres.")
  .refine((value) => value.startsWith("/") && !value.includes("\\") && !/[\u0000-\u001f\u007f]/.test(value) && !value.split("/").some((segment) => segment === "." || segment === ".."), "La ruta IIS debe comenzar por / y no contener .. ni caracteres no permitidos.");
export const iisWebPageCreateFields = {
  siteName: iisSiteNameSchema,
  targetPath: iisTargetPathSchema.default("/"),
  subfolder: webPageSubfolderSchema.optional(),
  fileName: webPageFileNameSchema.default("index.html"),
  html: webPageHtmlSchema,
  overwrite: z.boolean().optional(),
};
export const iisWebPageCreateSchema = z.object(iisWebPageCreateFields).strict();
export const fileDestinationSchema = z.string().min(1, "La ruta de destino es obligatoria").max(4096, "La ruta de destino es demasiado larga");
export const fileChangeSchema = z.object({
  path: pathInputSchema,
  destination: fileDestinationSchema.optional(),
  content: fileContentSchema.optional(),
  overwrite: z.boolean().optional(),
  shareName: shareNameSchema.optional(),
  owner: ownerSchema.optional(),
  group: groupSchema.optional(),
  mode: modeSchema.optional(),
  principal: principalSchema.optional(),
  access: accessSchema.optional(),
  acl: z.array(aclEntrySchema).max(20, "La lista de ACL es demasiado larga").optional(),
  recursive: z.boolean().optional(),
}).strict();

export const packageQuerySchema = z.object({
  filter: z.string().trim().max(100, "El filtro de paquetes no es válido").refine(noControlChars, "El filtro de paquetes no es válido").optional(),
  limit: inventoryLimitSchema,
}).strict();

export const auditFilterShape = {
  eventType: z.string().trim().min(1, "El tipo de evento no es válido").max(120, "El tipo de evento no es válido").regex(/^[A-Za-z0-9._:-]+$/, "El tipo de evento no es válido").optional(),
  actor: z.string().trim().min(1, "El actor no es válido").max(200, "El actor no es válido").optional(),
  targetType: z.string().trim().min(1, "El tipo de objetivo no es válido").max(100, "El tipo de objetivo no es válido").optional(),
  targetId: z.string().trim().min(1, "El identificador de objetivo no es válido").max(200, "El identificador de objetivo no es válido").optional(),
  from: isoDateSchema.optional(),
  to: isoDateSchema.optional(),
};
export const auditSearchSchema = z.object({
  ...auditFilterShape,
  limit: z.number().int("El límite debe estar entre 1 y 200").min(1, "El límite debe estar entre 1 y 200").max(200, "El límite debe estar entre 1 y 200").optional(),
}).strict();
export const auditExportQuerySchema = z.object({
  format: z.enum(["jsonl", "csv"]).default("jsonl"),
  ...auditFilterShape,
  limit: z.coerce.number().int().min(1).max(5000).default(1000),
});

export const networkProbeFields = {
  mode: z.enum(["ping", "dns", "tcp", "traceroute"]),
  target: z.string().trim().min(1).max(253),
  port: z.number().int().min(1).max(65535).optional(),
};
export const rebootVerificationSchema = z.object({
  since: isoDateSchema.optional(),
}).strict();
export const windowsEventExportSchema = z.object({
  logName: z.enum(["Application", "System", "Security"], "El registro de eventos debe ser Application, System o Security"),
  level: z.enum(["critical", "error", "warning", "info", "debug"], "El nivel de evento no es válido").optional(),
  since: isoDateSchema.optional(),
  maxEvents: z.number().int("El máximo de eventos debe estar entre 1 y 100").min(1, "El máximo de eventos debe estar entre 1 y 100").max(100, "El máximo de eventos debe estar entre 1 y 100").optional(),
  format: z.enum(["jsonl", "csv"], "El formato debe ser jsonl o csv").optional(),
}).strict();
export const windowsEventExportFields = windowsEventExportSchema.shape;

export const webDeployPlanSchema = z.object({
  webServer: z.enum(["auto", "nginx", "apache2", "caddy", "haproxy"], { message: "El servidor web debe ser auto, nginx, apache2, caddy o haproxy." }).default("auto"),
  port: z.number().int("El puerto debe ser un entero.").min(1, "El puerto debe estar entre 1 y 65535.").max(65535, "El puerto debe estar entre 1 y 65535.").default(80),
  serverName: z.string().trim().min(1, "Indica el serverName.").max(253, "El serverName es demasiado largo.")
    .regex(/^[A-Za-z0-9*_.-]+$/, "Usa un dominio, IP o _ sin rutas ni caracteres especiales.").default("_"),
  siteName: z.string().trim().min(1, "Indica el nombre del sitio.").max(64, "El nombre del sitio es demasiado largo.")
    .regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/, "Usa un nombre de sitio sin rutas ni caracteres especiales.")
    .refine((value) => !value.includes(".."), "El nombre del sitio no es válido.").default("infraops-site"),
  documentRoot: z.string().trim().min(1, "Indica la carpeta raíz del sitio.").max(512, "La ruta es demasiado larga.")
    .regex(/^\/[A-Za-z0-9._/-]*$/, "Usa una ruta absoluta de Linux sin caracteres especiales.")
    .refine((value) => !value.split("/").some((segment) => segment === "." || segment === ".."), "La ruta no puede contener . ni ..")
    .default("/var/www/infraops-site"),
}).strict();
export const webDeployPlanFields = webDeployPlanSchema.shape;
