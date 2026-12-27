export { capabilities, getCapability } from "./registry.js";
export { defineCapability } from "./contract.js";
export type { CapabilityContext, CapabilityDefinition, CapabilityInputShape, CapabilityPermission, RegisteredCapability } from "./contract.js";
export { registerMcpCapabilities, textResult, toolError } from "./mcp-adapter.js";
