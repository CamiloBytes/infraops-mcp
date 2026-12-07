import type { CloudProviderRegistry } from "../interfaces/cloud-provider.js";
import { parseCloudProfiles } from "./config.js";
import type { CloudProfile } from "./config.js";
import { AwsInventoryProvider } from "./aws-provider.js";
import { AzureInventoryProvider } from "./azure-provider.js";

export function createCloudProviders(): CloudProviderRegistry {
  return new Map(parseCloudProfiles().map((profile) => [profile.id, createCloudProvider(profile)]));
}

export function createCloudProvider(profile: CloudProfile) {
  return profile.provider === "aws" ? new AwsInventoryProvider(profile) : new AzureInventoryProvider(profile);
}
