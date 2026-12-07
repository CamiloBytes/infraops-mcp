import type { CloudAction, CloudConnection, DiscoveredInstance } from "@infraops/contracts";

export interface CloudInventoryProvider {
  readonly connection: CloudConnection;
  discover(): Promise<DiscoveredInstance[]>;
  get(resourceId: string, region: string): Promise<DiscoveredInstance>;
  execute(resourceId: string, region: string, action: CloudAction): Promise<void>;
}

export type CloudProviderRegistry = ReadonlyMap<string, CloudInventoryProvider>;
