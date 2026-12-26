import { z } from "zod";
import type { CloudAction, CloudActionRequest, CloudActionStatus, CloudConnectionInput, CloudInstance, User } from "@infraops/contracts";
import type { CloudConnectionService } from "./cloud-connection-service.js";
import type { CloudProviderRegistry } from "../interfaces/cloud-provider.js";
import type { CloudRepository } from "../interfaces/cloud-repository.js";
import type { InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import { AccessError, ConnectorError, MissingEntityError, ValidationError } from "./infrastructure-service.js";
import { can, canAccessServer } from "./authorization-service.js";

function requirePermission(user: User, permission: string) {
  if (!can(user, permission)) throw new AccessError("No tienes permiso para esta operación cloud");
}

export class CloudService {
  constructor(private readonly repository: CloudRepository, private readonly identities: InfrastructureRepository,
    private readonly providers: CloudProviderRegistry, private readonly connectionStore?: CloudConnectionService) {}

  private discoveryAccess(user: User, permission: string) {
    requirePermission(user, permission);
    if (user.allowedServerIds !== null) throw new AccessError("El descubrimiento e importación requieren alcance general");
  }

  async connections(user: User) {
    this.discoveryAccess(user, "cloud:discover");
    return this.connectionStore ? this.connectionStore.list() : [...this.providers.values()].map((provider) => provider.connection);
  }

  createConnection(user: User, input: CloudConnectionInput) {
    if (!this.connectionStore) throw new ValidationError("El almacenamiento de conexiones no está disponible");
    return this.connectionStore.create(user, input);
  }

  private async provider(id: string) {
    const provider = this.connectionStore ? await this.connectionStore.provider(id) : this.providers.get(id);
    if (!provider) throw new ValidationError("La conexión cloud no está configurada");
    return provider;
  }

  async discover(user: User, connectionId: string) {
    this.discoveryAccess(user, "cloud:discover");
    try {
      const instances = await (await this.provider(connectionId)).discover();
      await this.identities.addAudit(user.id, "cloud.instances.discovered", "cloud-connection", connectionId, { count: instances.length });
      return instances;
    } catch (error) {
      if (error instanceof ValidationError) throw error;
      throw new ConnectorError("No se pudo consultar el proveedor cloud. Revisa la identidad, permisos y regiones configuradas.");
    }
  }

  private async readRemote(connectionId: string, resourceId: string, region: string) {
    const provider = await this.provider(connectionId);
    if (!provider.connection.regions.includes(region) || resourceId.length > 1000) throw new ValidationError("Recurso o región fuera de la conexión");
    try { return await provider.get(resourceId, region); }
    catch { throw new ConnectorError("No se pudo verificar la instancia en su proveedor"); }
  }

  async importInstance(user: User, connectionId: string, resourceId: string, region: string) {
    this.discoveryAccess(user, "cloud:import");
    requirePermission(user, "cloud:discover");
    const connection = (await this.provider(connectionId)).connection;
    const instance = await this.readRemote(connectionId, resourceId, region);
    return this.repository.importInstance(connection, instance, user.id, {
      eventType: "cloud.instance.imported", targetType: "cloud-instance",
    });
  }

  list(user: User) {
    requirePermission(user, "cloud:read");
    return this.repository.listInstances({ allowedServerIds: user.allowedServerIds });
  }

  private async authorizedInstance(user: User, id: string, permission: string): Promise<CloudInstance> {
    requirePermission(user, permission);
    if (!z.uuid().safeParse(id).success) throw new ValidationError("Identificador de instancia inválido");
    if (!canAccessServer(user, id)) throw new AccessError("No tienes acceso a esta instancia");
    const instance = await this.repository.getInstance(id);
    if (!instance) throw new MissingEntityError("Instancia no encontrada");
    const connection = (await this.provider(instance.connectionId)).connection;
    if (connection.provider !== instance.provider || connection.scopeId !== instance.scopeId) throw new AccessError("La conexión cambió de cuenta o suscripción");
    return instance;
  }

  async refresh(user: User, id: string) {
    const instance = await this.authorizedInstance(user, id, "cloud:read");
    const current = await this.readRemote(instance.connectionId, instance.resourceId, instance.region);
    return this.repository.refreshInstance(id, current);
  }

  async request(user: User, id: string, action: CloudAction) {
    await this.authorizedInstance(user, id, "cloud:request");
    if (!["start", "stop", "restart"].includes(action)) throw new ValidationError("Acción cloud no permitida");
    return this.repository.createRequest(id, action, user, {
      eventType: "cloud.action.requested", targetType: "cloud-action", details: { instanceId: id, action },
    });
  }

  private finishRequest(id: string, actorId: string, expected: CloudActionStatus[], status: CloudActionStatus, result: string) {
    return this.repository.finishRequest(id, actorId, expected, status, result, {
      eventType: "cloud.action.result", targetType: "cloud-action", details: { status },
    });
  }

  listRequests(user: User) {
    requirePermission(user, "cloud:read");
    return this.repository.listRequests({
      allowedServerIds: user.allowedServerIds,
      ...(can(user, "cloud:approve") ? {} : { requestedBy: user.id }),
    });
  }

  private async reviewable(user: User, id: string): Promise<CloudActionRequest> {
    requirePermission(user, "cloud:approve");
    if (!z.uuid().safeParse(id).success) throw new ValidationError("Solicitud inválida");
    const request = await this.repository.getRequest(id);
    if (!request) throw new MissingEntityError("Solicitud no encontrada");
    if (request.requestedBy === user.id) throw new AccessError("Otra persona debe revisar tu solicitud");
    await this.authorizedInstance(user, request.instanceId, "cloud:approve");
    return request;
  }

  async decide(user: User, id: string, approve: boolean) {
    const request = await this.reviewable(user, id);
    if (request.status !== "pending") throw new ValidationError("La solicitud ya fue revisada");
    const requester = await this.identities.getUserById(request.requestedBy);
    if (approve && (!requester || !can(requester, "cloud:request") || !canAccessServer(requester, request.instanceId))) {
      throw new AccessError("La persona solicitante ya no tiene permiso para esta instancia");
    }
    const claimed = await this.repository.claimRequest(id, user, approve ? "executing" : "rejected", {
      eventType: approve ? "cloud.action.approved" : "cloud.action.rejected", targetType: "cloud-action",
    });
    if (!claimed) throw new ValidationError("La solicitud ya fue revisada");
    if (!approve) return claimed;
    const instance = await this.repository.getInstance(request.instanceId);
    if (!instance) throw new MissingEntityError("Instancia no encontrada");
    try {
      const state = await this.readRemote(instance.connectionId, instance.resourceId, instance.region);
      const allowed = request.action === "start"
        ? ["stopped", "deallocated"].includes(state.state)
        : state.state === "running";
      if (!allowed) {
        return this.finishRequest(id, user.id, ["executing"], "failed", "El estado actual de la instancia no admite esta operación. Actualiza y revisa el estado.");
      }
    } catch {
      return this.finishRequest(id, user.id, ["executing"], "failed", "No se pudo verificar el estado previo. No se envió la operación.");
    }
    try {
      await (await this.provider(instance.connectionId)).execute(instance.resourceId, instance.region, request.action);
    } catch {
      return this.finishRequest(id, user.id, ["executing"], "unknown", "Resultado incierto. Verifica el proveedor y concilia la solicitud antes de repetirla.");
    }
    return this.finishRequest(id, user.id, ["executing"], "submitted", "El proveedor aceptó la operación. Actualiza el estado y confirma su resultado en Aprobaciones.");
  }

  async resolve(user: User, id: string, succeeded: boolean, note: string) {
    const request = await this.reviewable(user, id);
    if (!note.trim() || note.length > 500) throw new ValidationError("Describe la verificación realizada en un máximo de 500 caracteres");
    if (!["submitted", "unknown", "executing"].includes(request.status)) throw new ValidationError("Esta solicitud no requiere conciliación");
    // An operation may still be in flight. Do not release its lock during the bounded execution window.
    if (request.status === "executing" && (!request.approvedAt || Date.now() - Date.parse(request.approvedAt) < 120_000)) throw new ValidationError("Espera a que termine la operación antes de conciliar");
    if (succeeded && request.action !== "restart") {
      const instance = await this.refresh(user, request.instanceId);
      const expected = request.action === "start" ? "running" : instance.provider === "azure" ? "deallocated" : "stopped";
      if (instance.state !== expected) throw new ValidationError("El proveedor todavía no confirma el estado esperado");
    }
    const result = await this.finishRequest(id, user.id, [request.status], succeeded ? "succeeded" : "failed", `Verificación manual: ${note.trim()}`);
    if (!result) throw new ValidationError("La solicitud cambió durante la revisión");
    return result;
  }
}
