import { ComputeManagementClient, type VirtualMachine } from "@azure/arm-compute";
import { AzureCliCredential, ClientSecretCredential, ManagedIdentityCredential, WorkloadIdentityCredential } from "@azure/identity";
import type { CloudAction, CloudConnection, DiscoveredInstance } from "@infraops/contracts";
import type { CloudInventoryProvider } from "../interfaces/cloud-provider.js";
import type { CloudProfile } from "./config.js";

type AzureProfile = Extract<CloudProfile, { provider: "azure" }>;

function credentials(profile: AzureProfile) {
  if (profile.credentialMode === "secret") return new ClientSecretCredential(profile.tenantId!, profile.clientId!, profile.clientSecret!);
  if (profile.credentialMode === "cli") return new AzureCliCredential();
  if (profile.credentialMode === "workload") return new WorkloadIdentityCredential({ clientId: profile.clientId, tenantId: profile.tenantId });
  if (profile.credentialMode === "environment") {
    const secret = process.env[profile.clientSecretEnv!];
    if (!secret) throw new Error("Falta el secreto de la identidad Azure configurada");
    return new ClientSecretCredential(profile.tenantId!, profile.clientId!, secret);
  }
  return new ManagedIdentityCredential(profile.clientId ? { clientId: profile.clientId } : {});
}

export function parseAzureResource(resourceId: string, subscriptionId: string) {
  const match = resourceId.match(/^\/subscriptions\/([0-9a-f-]+)\/resourceGroups\/([^/]+)\/providers\/Microsoft\.Compute\/virtualMachines\/([^/]+)$/i);
  if (!match || match[1]?.toLowerCase() !== subscriptionId.toLowerCase()) throw new Error("ID Azure fuera de la suscripción");
  return { group: match[2]!, name: match[3]! };
}

export function mapAzureInstance(vm: VirtualMachine): DiscoveredInstance {
  if (!vm.id || !vm.location) throw new Error("VM Azure sin identidad o región");
  const state = vm.instanceView?.statuses?.find((status) => status.code?.startsWith("PowerState/"))?.code?.split("/")[1];
  return {
    resourceId: vm.id.toLowerCase(), name: vm.name ?? vm.id, region: vm.location.toLowerCase(),
    state: state ?? "unknown", os: vm.storageProfile?.osDisk?.osType?.toLowerCase() ?? "unknown",
  };
}

export class AzureInventoryProvider implements CloudInventoryProvider {
  readonly connection: CloudConnection;
  constructor(private readonly profile: AzureProfile) {
    this.connection = { id: profile.id, name: profile.name, provider: "azure", scopeId: profile.subscriptionId.toLowerCase(), regions: profile.regions };
  }

  private client() {
    return new ComputeManagementClient(credentials(this.profile), this.profile.subscriptionId, { retryOptions: { maxRetries: 0 } });
  }

  async discover(): Promise<DiscoveredInstance[]> {
    const signal = AbortSignal.timeout(45_000);
    const result: DiscoveredInstance[] = [];
    const client = this.client();
    for await (const vm of client.virtualMachines.listAll({ abortSignal: signal })) {
      if (!vm.location || !this.profile.regions.includes(vm.location.toLowerCase())) continue;
      // listAll does not reliably include PowerState; fetch the instance view explicitly.
      const target = parseAzureResource(vm.id ?? "", this.profile.subscriptionId);
      const detail = await client.virtualMachines.get(target.group, target.name, { expand: "instanceView", abortSignal: signal });
      result.push(mapAzureInstance(detail));
      if (result.length > 1000) throw new Error("Reduce el alcance del catálogo cloud");
    }
    return result;
  }

  async get(resourceId: string, region: string): Promise<DiscoveredInstance> {
    if (!this.profile.regions.includes(region)) throw new Error("Región Azure fuera de alcance");
    const target = parseAzureResource(resourceId, this.profile.subscriptionId);
    const vm = await this.client().virtualMachines.get(target.group, target.name, { expand: "instanceView", abortSignal: AbortSignal.timeout(20_000) });
    const result = mapAzureInstance(vm);
    if (result.region !== region) throw new Error("La VM Azure cambió de región");
    return result;
  }

  async execute(resourceId: string, region: string, action: CloudAction): Promise<void> {
    if (!this.profile.regions.includes(region)) throw new Error("Región Azure fuera de alcance");
    const target = parseAzureResource(resourceId, this.profile.subscriptionId);
    const operations = this.client().virtualMachines;
    const options = { abortSignal: AbortSignal.timeout(25_000) };
    // begin* acknowledges submission only. Completion is explicitly reconciled in the panel.
    if (action === "start") await operations.beginStart(target.group, target.name, options);
    if (action === "stop") await operations.beginDeallocate(target.group, target.name, options);
    if (action === "restart") await operations.beginRestart(target.group, target.name, options);
  }
}
