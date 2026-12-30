import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const nameSchema = z.string().trim().min(1).max(127).regex(/^[A-Za-z0-9_.+-]{1,127}$/, "El nombre solo admite letras, números, punto, guion y signo más.");
const sizeMbSchema = z.number().int("El tamaño debe ser un entero.").min(1, "El tamaño debe estar entre 1 y 1048576 MiB.").max(1_048_576, "El tamaño debe estar entre 1 y 1048576 MiB.");
const deviceSchema = z.string().trim().regex(/^\/dev\/[A-Za-z0-9/_.-]{1,200}$/, "Indica un dispositivo /dev/ válido.").refine((value) => !value.includes(".."), "El dispositivo no puede contener ..");
const fstypeSchema = z.enum(["ext4", "xfs"], { message: "El filesystem debe ser ext4 o xfs." });
const optionsSchema = z.string().trim().min(1).max(200).regex(/^(?:defaults|noatime|nodiratime|relatime|ro|rw|nosuid|nodev|noexec|noauto|x-systemd\.automount)(?:,(?:defaults|noatime|nodiratime|relatime|ro|rw|nosuid|nodev|noexec|noauto|x-systemd\.automount))*$/, "Las opciones de montaje no están permitidas.");
const mountpointSchema = z.string().trim().min(2).max(255).regex(/^\/(?:mnt|media|srv|opt|var\/www)(?:\/[A-Za-z0-9_.-]+)+$/, "El punto de montaje debe estar bajo /mnt, /media, /srv, /opt o /var/www.");

const lvSchema = z.object({ vgName: nameSchema, lvName: nameSchema, sizeMb: sizeMbSchema }).strict();
const lvRemoveSchema = z.object({ vgName: nameSchema, lvName: nameSchema }).strict();
const snapshotSchema = z.object({ vgName: nameSchema, lvName: nameSchema, snapshotName: nameSchema, sizeMb: sizeMbSchema }).strict();
const snapshotRemoveSchema = z.object({ vgName: nameSchema, snapshotName: nameSchema }).strict();
const fstabSchema = z.object({
  name: nameSchema,
  enabled: z.boolean(),
  device: deviceSchema.optional(),
  mountpoint: mountpointSchema.optional(),
  fstype: fstypeSchema.optional(),
  options: optionsSchema.optional(),
}).strict().superRefine((value, context) => {
  if (!value.enabled) return;
  if (!value.device) context.addIssue({ code: "custom", path: ["device"], message: "Indica el dispositivo." });
  if (!value.mountpoint) context.addIssue({ code: "custom", path: ["mountpoint"], message: "Indica el punto de montaje." });
  if (!value.fstype) context.addIssue({ code: "custom", path: ["fstype"], message: "Indica el filesystem." });
  if (!value.options) context.addIssue({ code: "custom", path: ["options"], message: "Indica las opciones de montaje." });
});
const mkfsSchema = z.object({
  device: deviceSchema,
  fstype: fstypeSchema,
  label: z.string().trim().regex(/^[A-Za-z0-9_-]{1,16}$/, "La etiqueta admite hasta 16 caracteres alfanuméricos, guion o guion bajo.").optional(),
}).strict();
const expandSchema = z.object({ mountpoint: mountpointSchema }).strict();

type LvParams = { vgName: string; lvName: string; sizeMb: number };
type LvRemoveParams = { vgName: string; lvName: string };
type SnapshotParams = { vgName: string; lvName: string; snapshotName: string; sizeMb: number };
type SnapshotRemoveParams = { vgName: string; snapshotName: string };
type FstabParams = { name: string; enabled: boolean; device?: string; mountpoint?: string; fstype?: string; options?: string };
type MkfsParams = { device: string; fstype: string; label?: string };
type ExpandParams = { mountpoint: string };

export const linuxStorageOperations = [
  defineOperation({
    id: "linux.lvm.lv.create", version: 1, title: "Crear volumen lógico LVM",
    description: "Crea un LV en un VG existente con tamaño en MiB mediante el helper root controlado, verifica su existencia y lo elimina si falla. Requiere aprobación crítica.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: true,
    schema: lvSchema, summarize: (p: LvParams) => `Crear LV ${p.vgName}/${p.lvName} de ${p.sizeMb} MiB`,
    connectorCapability: "linux.storage", examples: [{ vgName: "vg_data", lvName: "lv_demo", sizeMb: 1024 }],
    warnings: ["Consume espacio libre del VG indicado.", "Solo se permite si LVM está disponible y el VG existe con espacio suficiente."],
    async readState({ connector, server, credentials, params }) {
      const s = await connector.getLinuxLvmLvState(server, credentials, String(params.vgName), String(params.lvName));
      return { value: s.present ? "present" : "absent", target: `lvm_lv:${params.vgName}/${params.lvName}`, snapshot: { available: s.available, present: s.present, sizeBytes: s.sizeBytes } };
    },
    requestedValue: () => "present",
    validateState(state) {
      const s = state.snapshot as { available?: boolean } | undefined;
      if (s?.available !== true) failPrecondition("LVM no está disponible o el VG no existe en el servidor");
      if (state.value === "present") failPrecondition("El volumen lógico ya existe");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) { await connector.removeLinuxLvmLv(server, credentials, String(params.vgName), String(params.lvName)); return; }
      await connector.createLinuxLvmLv(server, credentials, String(params.vgName), String(params.lvName), Number(params.sizeMb));
    },
    resultExtras: (state) => ({ lvmLvState: state.value, lvmLvPath: state.target.replace(/^lvm_lv:/, "/dev/") }),
  }),
  defineOperation({
    id: "linux.lvm.lv.remove", version: 1, title: "Eliminar volumen lógico LVM",
    description: "Elimina un LV existente mediante el helper root controlado y verifica su ausencia. Operación crítica sin rollback.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: false,
    schema: lvRemoveSchema, summarize: (p: LvRemoveParams) => `Eliminar LV ${p.vgName}/${p.lvName}`,
    connectorCapability: "linux.storage", examples: [{ vgName: "vg_data", lvName: "lv_demo" }],
    warnings: ["Elimina el volumen lógico y sus datos; no tiene rollback.", "No se permite si el LV está en uso o montado."],
    async readState({ connector, server, credentials, params }) {
      const s = await connector.getLinuxLvmLvState(server, credentials, String(params.vgName), String(params.lvName));
      return { value: s.present ? "present" : "absent", target: `lvm_lv:${params.vgName}/${params.lvName}`, snapshot: { available: s.available, present: s.present } };
    },
    requestedValue: () => "absent",
    validateState(state) {
      const s = state.snapshot as { available?: boolean; present?: boolean } | undefined;
      if (s?.available !== true) failPrecondition("LVM no está disponible o el VG no existe en el servidor");
      if (state.value !== "present") failPrecondition("El volumen lógico no existe");
    },
    async apply({ connector, server, credentials, params }) {
      await connector.removeLinuxLvmLv(server, credentials, String(params.vgName), String(params.lvName));
    },
    resultExtras: (state) => ({ lvmLvState: state.value }),
  }),
  defineOperation({
    id: "linux.lvm.snapshot.create", version: 1, title: "Crear snapshot LVM",
    description: "Crea un snapshot LVM de un volumen lógico existente mediante el helper root controlado, verifica su existencia y lo elimina si falla. Requiere aprobación crítica.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: true,
    schema: snapshotSchema, summarize: (p: SnapshotParams) => `Crear snapshot LVM ${p.vgName}/${p.snapshotName} de ${p.vgName}/${p.lvName} (${p.sizeMb} MiB)`,
    connectorCapability: "linux.storage", examples: [{ vgName: "vg_data", lvName: "lv_demo", snapshotName: "snap_demo", sizeMb: 512 }],
    warnings: ["Consume espacio libre del VG mientras el snapshot exista.", "El snapshot no sustituye un backup externo."],
    async readState({ connector, server, credentials, params }) {
      const s = await connector.getLinuxLvmSnapshotState(server, credentials, String(params.vgName), String(params.snapshotName));
      return { value: s.present ? "present" : "absent", target: `lvm_snapshot:${params.vgName}/${params.snapshotName}`, snapshot: { available: s.available, present: s.present, sizeBytes: s.sizeBytes } };
    },
    requestedValue: () => "present",
    validateState(state) {
      const s = state.snapshot as { available?: boolean } | undefined;
      if (s?.available !== true) failPrecondition("LVM no está disponible o el VG no existe en el servidor");
      if (state.value === "present") failPrecondition("El snapshot LVM ya existe");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) { await connector.removeLinuxLvmSnapshot(server, credentials, String(params.vgName), String(params.snapshotName)); return; }
      await connector.createLinuxLvmSnapshot(server, credentials, String(params.vgName), String(params.lvName), String(params.snapshotName), Number(params.sizeMb));
    },
    resultExtras: (state) => ({ lvmSnapshotState: state.value }),
  }),
  defineOperation({
    id: "linux.lvm.snapshot.remove", version: 1, title: "Eliminar snapshot LVM",
    description: "Elimina un snapshot LVM existente mediante el helper root controlado y verifica su ausencia. Operación crítica sin rollback.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: false,
    schema: snapshotRemoveSchema, summarize: (p: SnapshotRemoveParams) => `Eliminar snapshot LVM ${p.vgName}/${p.snapshotName}`,
    connectorCapability: "linux.storage", examples: [{ vgName: "vg_data", snapshotName: "snap_demo" }],
    warnings: ["Elimina el snapshot LVM y su espacio reservado; no tiene rollback."],
    async readState({ connector, server, credentials, params }) {
      const s = await connector.getLinuxLvmSnapshotState(server, credentials, String(params.vgName), String(params.snapshotName));
      return { value: s.present ? "present" : "absent", target: `lvm_snapshot:${params.vgName}/${params.snapshotName}`, snapshot: { available: s.available, present: s.present } };
    },
    requestedValue: () => "absent",
    validateState(state) {
      const s = state.snapshot as { available?: boolean; present?: boolean } | undefined;
      if (s?.available !== true) failPrecondition("LVM no está disponible o el VG no existe en el servidor");
      if (state.value !== "present") failPrecondition("El snapshot LVM no existe");
    },
    async apply({ connector, server, credentials, params }) {
      await connector.removeLinuxLvmSnapshot(server, credentials, String(params.vgName), String(params.snapshotName));
    },
    resultExtras: (state) => ({ lvmSnapshotState: state.value }),
  }),
  defineOperation({
    id: "linux.fstab.entry.set", version: 1, title: "Montar o retirar entrada fstab Linux",
    description: "Agrega una entrada administrada en /etc/fstab, crea el punto de montaje, monta el dispositivo y verifica; o desmonta y retira la entrada. Restaura el estado anterior si falla. Requiere aprobación crítica.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: true,
    schema: fstabSchema, summarize: (p: FstabParams) => `${p.enabled ? "Montar y persistir" : "Desmontar y retirar"} entrada fstab ${p.name}`,
    connectorCapability: "linux.storage", examples: [{ name: "datos", enabled: true, device: "/dev/sdb1", mountpoint: "/srv/datos", fstype: "ext4", options: "defaults,noatime" }],
    warnings: ["Una entrada fstab incorrecta puede afectar el arranque; el helper valida con findmnt y restaura fstab si el montaje falla.", "Solo se permiten dispositivos /dev y puntos de montaje bajo /mnt, /media, /srv, /opt o /var/www."],
    async readState({ connector, server, credentials, params }) {
      const s = await connector.getLinuxFstabState(server, credentials, String(params.name));
      const applied = params.enabled === true ? s.present && s.mounted : !s.present;
      return { value: applied ? (params.enabled === true ? "present" : "absent") : "pending", target: `fstab:${params.name}`, snapshot: { available: s.available, present: s.present, mounted: s.mounted, device: s.device, mountpoint: s.mountpoint, fstype: s.fstype, options: s.options } };
    },
    requestedValue: (params) => params.enabled === true ? "present" : "absent",
    validateState(state, { params }) {
      const s = state.snapshot as { available?: boolean; present?: boolean } | undefined;
      if (s?.available !== true) failPrecondition("Las herramientas de montaje/fstab no están disponibles en el servidor");
      if (params.enabled === true && s.present === true) failPrecondition("Ya existe una entrada fstab con ese nombre; retírala antes de recrearla");
      if (params.enabled === false && s.present !== true) failPrecondition("La entrada fstab no existe");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const s = options.snapshot as { present?: boolean; device?: string | null; mountpoint?: string | null; fstype?: string | null; options?: string | null } | undefined;
      if (options.revert) {
        if (s?.present && s.device && s.mountpoint && s.fstype && s.options) await connector.setLinuxFstab(server, credentials, String(params.name), { device: s.device, mountpoint: s.mountpoint, fstype: s.fstype, options: s.options });
        else await connector.setLinuxFstab(server, credentials, String(params.name), null);
        return;
      }
      if (params.enabled === true) {
        await connector.setLinuxFstab(server, credentials, String(params.name), { device: String(params.device), mountpoint: String(params.mountpoint), fstype: String(params.fstype), options: String(params.options) });
      } else {
        await connector.setLinuxFstab(server, credentials, String(params.name), null);
      }
    },
    resultExtras: (state) => ({ fstabState: state.value, fstabTarget: state.target }),
  }),
  defineOperation({
    id: "linux.fs.mkfs", version: 1, title: "Crear filesystem con mkfs",
    description: "Formatea un dispositivo de bloque no montado con ext4 o xfs mediante el helper root controlado y verifica el tipo resultante. Operación crítica destructiva sin rollback.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 120_000, maxAttempts: 1, supportsRollback: false,
    schema: mkfsSchema, summarize: (p: MkfsParams) => `Formatear ${p.device} como ${p.fstype}${p.label ? ` (etiqueta ${p.label})` : ""}`,
    connectorCapability: "linux.storage", examples: [{ device: "/dev/sdb1", fstype: "ext4", label: "datos" }],
    warnings: ["mkfs destruye todos los datos del dispositivo; no tiene rollback.", "El dispositivo debe existir y no estar montado; el preflight rechaza si ya tiene el mismo filesystem."],
    async readState({ connector, server, credentials, params }) {
      const s = await connector.getLinuxMkfsState(server, credentials, String(params.device));
      return { value: s.fstype ?? "unformatted", target: `mkfs:${params.device}`, snapshot: { available: s.available, exists: s.exists, mounted: s.mounted, fstype: s.fstype } };
    },
    requestedValue: (params) => String(params.fstype),
    validateState(state, { params }) {
      const s = state.snapshot as { available?: boolean; exists?: boolean; mounted?: boolean } | undefined;
      if (s?.available !== true) failPrecondition("blkid/findmnt no están disponibles en el servidor");
      if (s.exists !== true) failPrecondition("El dispositivo de bloque no existe");
      if (s.mounted === true) failPrecondition("El dispositivo está montado; desmóntalo antes de formatearlo");
      if (state.value === params.fstype) failPrecondition(`El dispositivo ya tiene filesystem ${params.fstype}`);
    },
    async apply({ connector, server, credentials, params }) {
      await connector.runLinuxMkfs(server, credentials, String(params.device), String(params.fstype), params.label ? String(params.label) : null);
    },
    resultExtras: (state) => ({ filesystemType: state.value }),
  }),
  defineOperation({
    id: "linux.fs.expand", version: 1, title: "Expandir filesystem montado",
    description: "Expande online un filesystem ext4/xfs/btrfs montado para usar todo su dispositivo subyacente mediante el helper root controlado y verifica el tamaño. Requiere aprobación crítica.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 120_000, maxAttempts: 1, supportsRollback: false,
    schema: expandSchema, summarize: (p: ExpandParams) => `Expandir filesystem montado en ${p.mountpoint}`,
    connectorCapability: "linux.storage", examples: [{ mountpoint: "/srv/datos" }],
    warnings: ["La expansión no reduce ni revierte el tamaño del filesystem.", "Requiere que el dispositivo subyacente ya tenga espacio adicional (por ejemplo tras lvextend)."],
    async readState({ connector, server, credentials, params }) {
      const s = await connector.getLinuxFsState(server, credentials, String(params.mountpoint));
      const expandable = s.available && s.exists && s.mounted && s.deviceBytes !== null && s.fsBytes !== null && s.deviceBytes - s.fsBytes > 1_048_576;
      return { value: expandable ? "expandable" : "expanded", target: `fs:${params.mountpoint}`, snapshot: { available: s.available, exists: s.exists, mounted: s.mounted, fstype: s.fstype, device: s.device, deviceBytes: s.deviceBytes, fsBytes: s.fsBytes } };
    },
    requestedValue: () => "expanded",
    validateState(state) {
      const s = state.snapshot as { available?: boolean; exists?: boolean; mounted?: boolean; fstype?: string | null } | undefined;
      if (s?.available !== true) failPrecondition("Las herramientas de filesystem no están disponibles en el servidor");
      if (s.exists !== true || s.mounted !== true) failPrecondition("El punto de montaje no existe o no está montado");
      if (!["ext4", "xfs", "btrfs"].includes(String(s.fstype))) failPrecondition("El filesystem no está soportado para expansión");
      if (state.value === "expanded") failPrecondition("El filesystem ya usa todo el dispositivo disponible");
    },
    async apply({ connector, server, credentials, params }) {
      await connector.expandLinuxFilesystem(server, credentials, String(params.mountpoint));
    },
    resultExtras: (state) => ({ filesystemState: state.value }),
  }),
];
