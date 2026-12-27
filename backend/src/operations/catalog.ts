import type { RegisteredOperation } from "./controlled-operation.js";
import { linuxOperations } from "./linux.js";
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
  ...linuxOperations,
];

export type OperationId = (typeof definitions)[number]["id"];
export type OperationDefinition = RegisteredOperation<OperationId>;

export const operationCatalog: readonly OperationDefinition[] = definitions;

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
