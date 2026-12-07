import { EC2Client, DescribeInstancesCommand, StartInstancesCommand, StopInstancesCommand, RebootInstancesCommand, type Instance } from "@aws-sdk/client-ec2";
import { STSClient, GetCallerIdentityCommand } from "@aws-sdk/client-sts";
import { defaultProvider } from "@aws-sdk/credential-provider-node";
import type { CloudAction, CloudConnection, DiscoveredInstance } from "@infraops/contracts";
import type { CloudInventoryProvider } from "../interfaces/cloud-provider.js";
import type { CloudProfile } from "./config.js";

type AwsProfile = Extract<CloudProfile, { provider: "aws" }>;

export function mapAwsInstance(instance: Instance, region: string): DiscoveredInstance {
  if (!instance.InstanceId) throw new Error("La instancia AWS no tiene ID");
  return {
    resourceId: instance.InstanceId,
    name: instance.Tags?.find((tag) => tag.Key === "Name")?.Value || instance.InstanceId,
    region, state: instance.State?.Name ?? "unknown",
    os: instance.Platform?.toLowerCase() === "windows" ? "windows" : instance.PlatformDetails ?? "linux",
  };
}

export class AwsInventoryProvider implements CloudInventoryProvider {
  readonly connection: CloudConnection;
  private readonly credentials;
  constructor(private readonly profile: AwsProfile) {
    this.credentials = profile.credentials ?? defaultProvider(profile.profile ? { profile: profile.profile } : {});
    this.connection = { id: profile.id, name: profile.name, provider: "aws", scopeId: profile.accountId, regions: profile.regions };
  }

  private client(region: string) {
    if (!this.profile.regions.includes(region)) throw new Error("Región AWS fuera de alcance");
    return new EC2Client({ region, credentials: this.credentials, maxAttempts: 1 });
  }

  private async verifyAccount(region: string, signal: AbortSignal) {
    const sts = new STSClient({ region, credentials: this.credentials, maxAttempts: 1 });
    try {
      const identity = await sts.send(new GetCallerIdentityCommand({}), { abortSignal: signal });
      if (identity.Account !== this.profile.accountId) throw new Error("La identidad AWS pertenece a otra cuenta");
    } finally { sts.destroy(); }
  }

  async discover(): Promise<DiscoveredInstance[]> {
    const signal = AbortSignal.timeout(45_000);
    const result: DiscoveredInstance[] = [];
    for (const region of this.profile.regions) {
      await this.verifyAccount(region, signal);
      const client = this.client(region);
      try {
        let nextToken: string | undefined;
        do {
          const page = await client.send(new DescribeInstancesCommand({ MaxResults: 100, NextToken: nextToken }), { abortSignal: signal });
          for (const reservation of page.Reservations ?? []) {
            for (const instance of reservation.Instances ?? []) result.push(mapAwsInstance(instance, region));
          }
          if (result.length > 1000) throw new Error("Reduce el alcance del catálogo cloud");
          nextToken = page.NextToken;
        } while (nextToken);
      } finally { client.destroy(); }
    }
    return result;
  }

  async get(resourceId: string, region: string): Promise<DiscoveredInstance> {
    if (!/^i-[0-9a-f]{8,17}$/.test(resourceId)) throw new Error("ID de instancia AWS inválido");
    const signal = AbortSignal.timeout(20_000);
    await this.verifyAccount(region, signal);
    const client = this.client(region);
    try {
      const page = await client.send(new DescribeInstancesCommand({ InstanceIds: [resourceId] }), { abortSignal: signal });
      const instance = page.Reservations?.flatMap((item) => item.Instances ?? []).find((item) => item.InstanceId === resourceId);
      if (!instance) throw new Error("Instancia AWS no encontrada");
      return mapAwsInstance(instance, region);
    } finally { client.destroy(); }
  }

  async execute(resourceId: string, region: string, action: CloudAction): Promise<void> {
    // Recheck identity immediately before sending a mutation. Mutations have no SDK retries.
    const signal = AbortSignal.timeout(25_000);
    await this.verifyAccount(region, signal);
    const client = this.client(region);
    try {
      const input = { InstanceIds: [resourceId] };
      if (action === "start") await client.send(new StartInstancesCommand(input), { abortSignal: signal });
      if (action === "stop") await client.send(new StopInstancesCommand(input), { abortSignal: signal });
      if (action === "restart") await client.send(new RebootInstancesCommand(input), { abortSignal: signal });
    } finally { client.destroy(); }
  }
}
