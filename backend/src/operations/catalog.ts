import { computeOperationCatalogIntegrity } from "./catalog-metadata.js";
import type { RegisteredOperation } from "./controlled-operation.js";
import { linuxOperations } from "./linux.js";
import { linuxAccessOperations } from "./linux/access.js";
import { linuxFirewallOperations } from "./linux/firewall.js";
import { linuxBootstrapOperations } from "./linux/bootstrap.js";
import { linuxPackageOperations } from "./linux/packages.js";
import { linuxPowerOperations } from "./linux/power.js";
import { linuxSecurityOperations } from "./linux/security.js";
import { linuxFilesOperations } from "./linux/files.js";
import { linuxStorageOperations } from "./linux/storage.js";
import { linuxNetworkOperations } from "./linux/network.js";
import { linuxLogsOperations } from "./linux/logs.js";
import { linuxBackupOperations } from "./linux/backup.js";
import { linuxAppsOperations } from "./linux/apps.js";
import { linuxTlsOperations } from "./linux/tls.js";
import { linuxWebOperations } from "./linux/web.js";
import { linuxWebSiteOperations } from "./linux/web-site-create.js";
import { windowsCertificateOperations } from "./windows/certificates.js";
import { windowsFirewallOperations } from "./windows/firewall.js";
import { windowsHostOperations } from "./windows/host.js";
import { windowsIdentityOperations } from "./windows/identity.js";
import { windowsIisOperations } from "./windows/iis.js";
import { windowsPowerOperations } from "./windows/power.js";
import { windowsRegistryOperations } from "./windows/registry.js";
import { windowsScheduledTaskOperations } from "./windows/scheduled-tasks.js";
import { windowsServiceOperations } from "./windows/services.js";
import { windowsStorageOperations } from "./windows/storage.js";
import { windowsVssOperations } from "./windows/vss.js";

const definitions = [
  ...windowsFirewallOperations,
  ...windowsScheduledTaskOperations,
  ...windowsHostOperations,
  ...windowsServiceOperations,
  ...windowsIdentityOperations,
  ...windowsIisOperations,
  ...windowsPowerOperations,
  ...windowsRegistryOperations,
  ...windowsStorageOperations,
  ...windowsCertificateOperations,
  ...windowsVssOperations,
  ...linuxOperations,
  ...linuxFirewallOperations,
  ...linuxPackageOperations,
  ...linuxBootstrapOperations,
  ...linuxAccessOperations,
  ...linuxWebOperations,
  ...linuxWebSiteOperations,
  ...linuxPowerOperations,
  ...linuxSecurityOperations,
  ...linuxFilesOperations,
  ...linuxStorageOperations,
  ...linuxNetworkOperations,
  ...linuxLogsOperations,
  ...linuxBackupOperations,
  ...linuxAppsOperations,
  ...linuxTlsOperations,
];

export type OperationId = (typeof definitions)[number]["id"];
export type OperationDefinition = RegisteredOperation<OperationId>;

export const operationCatalog: readonly OperationDefinition[] = definitions;
export const operationCatalogIntegrity = computeOperationCatalogIntegrity(operationCatalog);

export function verifyOperationCatalogIntegrity(expectedDigest: string): void {
  const normalized = expectedDigest.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normalized)) {
    throw new Error("OPERATION_CATALOG_DIGEST debe ser un SHA-256 hexadecimal de 64 caracteres");
  }
  if (normalized !== operationCatalogIntegrity.digest) {
    throw new Error(`El catálogo de operaciones no coincide con OPERATION_CATALOG_DIGEST (esperado ${normalized}, actual ${operationCatalogIntegrity.digest})`);
  }
}

export function getOperationDefinition(id: string): OperationDefinition | null {
  return operationCatalog.find((operation) => operation.id === id) ?? null;
}

export function operationSupportsRollback(id: string): boolean {
  return getOperationDefinition(id)?.supportsRollback ?? false;
}

export { defineOperation, OperationPreconditionError, failPrecondition, parseControlledOperationParams } from "./controlled-operation.js";
export type { CapabilityOperationDefinition, OperationApplyOptions, OperationContext, OperationRuntimeContext, OperationState, OperationStateValue, RegisteredOperation } from "./controlled-operation.js";
export { isProtectedWindowsLocalUser, windowsLocalGroupLabels, windowsLocalGroupSids } from "./windows/identity.js";
export { isProtectedWindowsProcess } from "./windows/host.js";
export { isProtectedWindowsProgram } from "./windows/scheduled-tasks.js";
export { isProtectedWindowsService } from "./windows/services.js";
