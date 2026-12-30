import { z } from "zod";
import type { OperationRequest, OperationWindow, ServerCredentials, ServerRecord, User } from "../types/domain.js";
import type { InfrastructureRepository } from "../interfaces/infrastructure-repository.js";
import type { ConnectorRegistry, ServerConnector } from "../interfaces/server-connector.js";
import { connectorSupports } from "../interfaces/server-connector.js";
import { decryptSecret } from "../crypto.js";
import { config } from "../config.js";
import {
  getOperationDefinition,
  OperationPreconditionError,
  operationCatalog,
  operationCatalogIntegrity,
  parseControlledOperationParams,
  type OperationDefinition,
  type OperationState,
  type OperationStateValue,
} from "./catalog.js";
import { DEFAULT_OPERATION_MAX_OUTPUT_BYTES } from "./controlled-operation.js";
import { serializeOperationResult } from "./result.js";
import { OperationQueue, type OperationAuditDetails, type OperationExecutionOutcome } from "./queue.js";
import { protectOperationParams, redactOperationParamsJson, revealOperationParams } from "./secret-params.js";
import { operationMetadata, operationRequiredApprovals, operationWarnings } from "./catalog-metadata.js";
import { sendWebhookNotifications, validWebhookUrls } from "../notifications.js";
import { runbookCatalog, runbookCatalogIntegrity } from "./runbooks.js";
import { AccessError, ConnectorError, MissingEntityError, ValidationError } from "../services/errors.js";
import { operationPreviewSchema, operationRequestSchema, operationWindowInputSchema } from "../validation/inputs.js";
import { can, canAccessServer } from "../services/authorization-service.js";
import { RepositoryOperationLedger, type OperationLedger } from "./operation-ledger.js";
import type { RealtimeHub } from "../realtime/hub.js";
import { publishOperationEvent } from "../realtime/events.js";

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, message: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return new Promise<T>((resolve, reject) => {
    timer = setTimeout(() => reject(new Error(message)), timeoutMs);
    promise.then(
      (value) => { if (timer) clearTimeout(timer); resolve(value); },
      (error) => { if (timer) clearTimeout(timer); reject(error); },
    );
  });
}

/**
 * Deep module del ciclo de vida de operaciones controladas: ventanas,
 * dedupe, plan, aprobaciones (v?a OperationLedger), cola, ejecuci?n,
 * verificaci?n, rollback y notificaciones. Los callers HTTP/GraphQL/MCP
 * solo delegan en esta interface.
 */
export class OperationEngine {
  private readonly operationQueue: OperationQueue;
  private readonly ledger: OperationLedger;

  constructor(
    private readonly repository: InfrastructureRepository,
    private readonly connectors: ConnectorRegistry,
    ledger?: OperationLedger,
    private readonly realtime?: RealtimeHub,
  ) {
    this.ledger = ledger ?? new RepositoryOperationLedger(repository);
    this.operationQueue = new OperationQueue(
      this.repository,
      (actorId, eventType, operationId, details) =>
        this.repository.addAudit(actorId, eventType, "operation", operationId, details),
      {
        leaseTimeoutMs: config.operationLeaseTimeoutMs,
        retryBackoffMs: config.operationRetryBackoffMs,
        maxRetryBackoffMs: config.operationMaxRetryBackoffMs,
      },
    );
  }

  private require(user: User, permission: string): void {
    if (!can(user, permission)) throw new AccessError("No tienes permiso para esta operaci?n");
  }

  private async authorizedServer(user: User, id: string, permission: string): Promise<ServerRecord> {
    this.require(user, permission);
    if (!z.uuid().safeParse(id).success) throw new ValidationError("Identificador de servidor no v?lido");
    if (!canAccessServer(user, id)) throw new AccessError("No tienes acceso a este servidor");
    const server = await this.repository.getServer(id);
    if (!server) throw new MissingEntityError("Servidor no encontrado");
    return server;
  }

  private credentials(ciphertext: string): ServerCredentials {
    return JSON.parse(decryptSecret(ciphertext)) as ServerCredentials;
  }

  async listOperationCatalog(user: User) {
    this.require(user, "servers:read");
    return operationCatalog.map((operation) => {
      const metadata = operationMetadata(operation);
      return {
        id: operation.id,
        version: operation.version,
        title: operation.title,
        description: operation.description,
        os: operation.os,
        connector: operation.connector,
        permission: operation.permission,
        risk: operation.risk,
        requiresApproval: operation.requiresApproval,
        supportsDryRun: operation.supportsDryRun,
        timeoutMs: operation.timeoutMs,
        maxAttempts: operation.maxAttempts,
        supportsRollback: operation.supportsRollback,
        requiredApprovals: metadata.requiredApprovals,
        maxOutputBytes: metadata.maxOutputBytes,
        idempotent: metadata.idempotent,
        warnings: metadata.warnings,
        examples: metadata.examples,
        allowed: can(user, operation.permission),
        paramsSchema: metadata.paramsSchema,
      };
    });
  }

  async listRunbooks(user: User) {
    this.require(user, "servers:read");
    return { runbooks: runbookCatalog, integrity: runbookCatalogIntegrity };
  }

  async getOperationCatalogIntegrity(user: User) {
    this.require(user, "servers:read");
    const pinned = config.operationCatalogDigest.toLowerCase();
    return {
      ...operationCatalogIntegrity,
      pinned: Boolean(pinned),
      matchesPinned: pinned ? pinned === operationCatalogIntegrity.digest : null,
    };
  }

  private async notifyOperation(
    event: string,
    operation: OperationRequest,
    extra: { actorId?: string; target?: string; approvalCount?: number; requiredApprovals?: number; status?: string },
  ): Promise<void> {
    if (this.realtime) {
      publishOperationEvent(this.realtime, event, operation, extra);
    }
    const urls = validWebhookUrls(config.notificationWebhookUrls);
    if (!urls.length) return;
    let summary: string | null = null;
    let target: string | null = extra.target ?? null;
    try {
      const plan = JSON.parse(operation.planJson) as { summary?: unknown; target?: unknown };
      if (!target && typeof plan.target === "string") target = plan.target;
      if (typeof plan.summary === "string") summary = plan.summary;
    } catch {
      // Plan inválido: la notificación sigue siendo válida con los campos básicos.
    }
    try {
      await sendWebhookNotifications(urls, {
        event,
        operationId: operation.id,
        operationType: operation.operationId,
        serverId: operation.serverId,
        serverName: operation.serverName,
        status: extra.status ?? operation.status,
        target,
        summary,
        approvalCount: extra.approvalCount ?? operation.approvalCount ?? null,
        requiredApprovals: extra.requiredApprovals ?? operation.requiredApprovals ?? null,
        actorId: extra.actorId ?? null,
        timestamp: new Date().toISOString(),
      });
    } catch {
      // Las notificaciones son best-effort: nunca afectan la solicitud, aprobación o ejecución.
    }
  }

  private redactOperation(operation: OperationRequest): OperationRequest {
    const definition = getOperationDefinition(operation.operationId);
    if (!definition?.secretParams?.length) return operation;
    return { ...operation, paramsJson: redactOperationParamsJson(definition.secretParams, operation.paramsJson) };
  }

  async listOperations(user: User): Promise<OperationRequest[]> {
    this.require(user, "servers:read");
    const operations = await this.repository.listOperations({
      allowedServerIds: user.allowedServerIds,
      ...(can(user, "actions:approve") ? {} : { requestedBy: user.id }),
    });
    return operations.map((operation) => this.redactOperation(operation));
  }

  async getOperation(user: User, id: string): Promise<OperationRequest> {
    this.require(user, "servers:read");
    const operation = await this.repository.getOperation(id, {
      allowedServerIds: user.allowedServerIds,
      ...(can(user, "actions:approve") ? {} : { requestedBy: user.id }),
    });
    if (!operation) throw new MissingEntityError("Solicitud de operación no encontrada");
    return this.redactOperation(operation);
  }

  async listOperationWindows(user: User): Promise<OperationWindow[]> {
    this.require(user, "servers:read");
    const windows = await this.repository.listOperationWindows();
    return windows.filter((window) => window.serverId === null || user.allowedServerIds === null || user.allowedServerIds.includes(window.serverId));
  }

  async createOperationWindow(user: User, input: { name: string; kind: string; serverId?: string | null; startsAt: string; endsAt: string }): Promise<OperationWindow> {
    this.require(user, "settings:manage");
    const parsedInput = operationWindowInputSchema.safeParse(input);
    if (!parsedInput.success) throw new ValidationError(parsedInput.error.issues[0]?.message ?? "Datos de la ventana no válidos");
    const { name, kind, serverId: requestedServerId, startsAt: startsAtRaw, endsAt: endsAtRaw } = parsedInput.data;
    const startsAt = new Date(startsAtRaw);
    const endsAt = new Date(endsAtRaw);
    if (Number.isNaN(startsAt.getTime()) || Number.isNaN(endsAt.getTime())) throw new ValidationError("Las fechas de la ventana no son válidas");
    if (endsAt.getTime() <= startsAt.getTime()) throw new ValidationError("La ventana debe terminar después de iniciar");
    if (endsAt.getTime() - startsAt.getTime() > 90 * 24 * 60 * 60 * 1000) throw new ValidationError("La ventana no puede superar 90 días");
    const serverId = requestedServerId ?? null;
    if (serverId) {
      const server = await this.repository.getServer(serverId);
      if (!server) throw new MissingEntityError("Servidor no encontrado");
      if (user.allowedServerIds !== null && !user.allowedServerIds.includes(serverId)) throw new AccessError("La ventana está fuera de tu alcance");
    }
    const created = await this.repository.createOperationWindow({
      name,
      kind,
      serverId,
      startsAt,
      endsAt,
      createdBy: user.id,
    });
    await this.repository.addAudit(user.id, "operation.window.created", "operation_window", created.id, {
      name: created.name,
      kind: created.kind,
      serverId: created.serverId,
      startsAt: created.startsAt,
      endsAt: created.endsAt,
    });
    return created;
  }

  async deleteOperationWindow(user: User, id: string): Promise<boolean> {
    this.require(user, "settings:manage");
    const deleted = await this.repository.deleteOperationWindow(id);
    if (!deleted) throw new MissingEntityError("Ventana de operación no encontrada");
    await this.repository.addAudit(user.id, "operation.window.deleted", "operation_window", id);
    return true;
  }

  private async ensureOperationAllowed(serverId: string, at: Date, breakGlass: boolean): Promise<void> {
    if (breakGlass) return;
    const windows = (await this.repository.listOperationWindows()).filter((window) => window.serverId === null || window.serverId === serverId);
    const active = windows.filter((window) => new Date(window.startsAt).getTime() <= at.getTime() && at.getTime() < new Date(window.endsAt).getTime());
    const freeze = active.find((window) => window.kind === "freeze");
    if (freeze) throw new ValidationError(`Operación bloqueada por congelamiento activo: ${freeze.name}`);
    const maintenance = windows.filter((window) => window.kind === "maintenance");
    if (maintenance.length > 0 && !active.some((window) => window.kind === "maintenance")) {
      throw new ValidationError("No hay una ventana de mantenimiento activa para este servidor");
    }
  }

  private operationConnector(server: ServerRecord, definition: OperationDefinition): ServerConnector {
    const connector = this.connectors[server.connector];
    if (!connector) throw new ConnectorError("La operación no está disponible para este servidor");
    if (!connectorSupports(connector, definition.connectorCapability)) {
      throw new ConnectorError("El conector no admite operaciones controladas");
    }
    return connector;
  }

  private async prepareOperation(user: User, input: { operationId: string; serverId: string; params?: Record<string, unknown>; breakGlass?: boolean }) {
    const definition = getOperationDefinition(input.operationId);
    if (!definition) throw new ValidationError("Operación no permitida");
    const server = await this.authorizedServer(user, input.serverId, "actions:request");
    if (server.os !== definition.os || server.connector !== definition.connector) {
      throw new ValidationError("La operación no aplica al servidor seleccionado");
    }
    const parsed = parseControlledOperationParams(definition, input.params ?? {});
    if (!parsed.success) throw new ValidationError(parsed.message);
    const params = parsed.params;
    const breakGlass = input.breakGlass === true;
    if (breakGlass && user.role !== "root") throw new AccessError("Solo el rol Root puede usar break-glass");
    await this.ensureOperationAllowed(server.id, new Date(), breakGlass);
    const connector = this.operationConnector(server, definition);
    const credentials = this.credentials(server.credentialCiphertext);
    const timeoutMs = Math.min(definition.timeoutMs, config.operationTimeoutMs);
    const context = { connector, server, credentials, params };
    let state: OperationState;
    try {
      state = await withTimeout(
        definition.readState(context),
        timeoutMs,
        "Tiempo de preparación de la operación agotado",
      );
    } catch (error) {
      if (error instanceof ValidationError) throw error;
      const detail = error instanceof Error ? error.message : String(error);
      console.error(`Fallo al preparar operación (${definition.id}) con ${server.host}: ${detail.slice(0, 400)}`);
      throw new ConnectorError("No se pudo preparar la operación en el servidor");
    }
    try {
      definition.validateState?.(state, context);
    } catch (error) {
      if (error instanceof OperationPreconditionError) throw new ValidationError(error.message);
      throw error;
    }
    const requestedValue = definition.requestedValue(params, state.value);
    const summary = (definition.summarize as (value: Record<string, unknown>) => string)(params);
    const requiredApprovals = operationRequiredApprovals(definition);
    const warnings = operationWarnings(definition);
    const activeOperations = await this.repository.listOperations({ allowedServerIds: [server.id] });
    for (const active of activeOperations) {
      if (!["pending", "queued", "running"].includes(active.status)) continue;
      try {
        const activePlan = JSON.parse(active.planJson) as { target?: unknown };
        if (typeof activePlan.target === "string" && activePlan.target === state.target) {
          throw new ValidationError("Ya existe una operación activa sobre el mismo recurso");
        }
      } catch (error) {
        if (error instanceof ValidationError) throw error;
      }
    }
    return { definition, server, params, breakGlass, state, requestedValue, summary, requiredApprovals, warnings };
  }

  async previewOperation(user: User, input: { operationId: string; serverId: string; params?: Record<string, unknown>; breakGlass?: boolean }) {
    this.require(user, "actions:request");
    const parsedInput = operationPreviewSchema.safeParse(input);
    if (!parsedInput.success) throw new ValidationError(parsedInput.error.issues[0]?.message ?? "Parámetros de vista previa no válidos");
    const prepared = await this.prepareOperation(user, {
      operationId: parsedInput.data.operationId,
      serverId: parsedInput.data.serverId,
      params: parsedInput.data.params ?? {},
      ...(parsedInput.data.breakGlass !== undefined ? { breakGlass: parsedInput.data.breakGlass } : {}),
    });
    const { definition, state, requestedValue, summary, requiredApprovals, warnings } = prepared;
    return {
      dryRun: true,
      operationId: definition.id,
      version: definition.version,
      title: definition.title,
      risk: definition.risk,
      summary,
      target: state.target,
      before: state.value,
      requested: requestedValue,
      impact: { before: state.value, requested: requestedValue },
      warnings,
      requiredApprovals,
      supportsRollback: definition.supportsRollback,
      maxOutputBytes: definition.maxOutputBytes,
    };
  }

  async requestOperation(user: User, input: { operationId: string; serverId: string; params?: Record<string, unknown>; justification: string; ticket: string; breakGlass?: boolean }): Promise<OperationRequest> {
    this.require(user, "actions:request");
    const parsedInput = operationRequestSchema.safeParse(input);
    if (!parsedInput.success) throw new ValidationError(parsedInput.error.issues[0]?.message ?? "Parámetros de operación no válidos");
    const { operationId, serverId, params: rawParams, justification, ticket, breakGlass: breakGlassInput } = parsedInput.data;
    const prepared = await this.prepareOperation(user, {
      operationId,
      serverId,
      params: rawParams ?? {},
      ...(breakGlassInput !== undefined ? { breakGlass: breakGlassInput } : {}),
    });
    const { definition, server, params, state, requestedValue, summary, requiredApprovals, warnings } = prepared;
    const plan = {
      operationId: definition.id,
      version: definition.version,
      summary,
      target: state.target,
      before: state.value,
      requested: requestedValue,
      warnings,
      requiredApprovals,
      impact: { before: state.value, requested: requestedValue },
      ...(state.snapshot !== undefined ? { snapshot: state.snapshot } : {}),
    };
    const pending = await this.repository.createOperation({
      operationId: definition.id,
      serverId: server.id,
      params: protectOperationParams(definition.secretParams, params),
      plan,
      requestedBy: user,
      justification,
      ticket,
      breakGlass: prepared.breakGlass,
      requiredApprovals,
    });
    await this.repository.addAudit(user.id, "operation.requested", "operation", pending.id, {
      operationId: definition.id,
      serverId: server.id,
      risk: definition.risk,
      target: state.target,
      ticket,
      breakGlass: prepared.breakGlass,
      requiredApprovals,
    });
    if (prepared.breakGlass) {
      await this.repository.addAudit(user.id, "operation.break_glass.used", "operation", pending.id, {
        operationId: definition.id,
        serverId: server.id,
        ticket,
      });
    }
    await this.notifyOperation("operation.requested", pending, { actorId: user.id, target: state.target });
    return this.redactOperation(pending);
  }

  async approveOperation(user: User, id: string): Promise<OperationRequest> {
    this.require(user, "actions:approve");
    const current = await this.repository.getOperation(id, { allowedServerIds: user.allowedServerIds });
    if (!current || current.status !== "pending") throw new MissingEntityError("Solicitud pendiente no encontrada");
    if (current.requestedBy === user.id) throw new AccessError("La persona que solicitó el cambio no puede aprobarlo");
    await this.ensureOperationAllowed(current.serverId, new Date(), current.breakGlass);
    const definition = getOperationDefinition(current.operationId);
    const decided = await this.ledger.decide(
      id,
      { id: user.id, allowedServerIds: user.allowedServerIds },
      "approved",
      { maxAttempts: definition?.maxAttempts ?? 1 },
    );
    if (!decided) {
      if ((current.approverIds ?? []).includes(user.id)) throw new ValidationError("Tu cuenta ya aprobó esta solicitud");
      throw new MissingEntityError("La solicitud ya fue revisada");
    }
    const approvalCount = decided.approvalCount ?? 1;
    const requiredApprovals = decided.requiredApprovals ?? 1;
    if (decided.status === "pending") {
      await this.repository.addAudit(user.id, "operation.approval.recorded", "operation", id, {
        operationId: decided.operationId,
        serverId: decided.serverId,
        approvalCount,
        requiredApprovals,
      });
      await this.notifyOperation("operation.approval.recorded", decided, { actorId: user.id, approvalCount, requiredApprovals });
      return this.redactOperation(decided);
    }
    await this.repository.addAudit(user.id, "operation.approved", "operation", id, {
      operationId: decided.operationId,
      serverId: decided.serverId,
      maxAttempts: decided.maxAttempts,
      approvalCount,
      requiredApprovals,
    });
    await this.notifyOperation("operation.approved", decided, { actorId: user.id, approvalCount, requiredApprovals });
    return this.redactOperation(decided);
  }

  async cancelOperation(user: User, id: string): Promise<OperationRequest> {
    this.require(user, "servers:read");
    const canReviewAny = can(user, "actions:approve");
    const current = await this.repository.getOperation(id, {
      allowedServerIds: user.allowedServerIds,
      ...(canReviewAny ? {} : { requestedBy: user.id }),
    });
    if (!current) throw new MissingEntityError("Solicitud de operación no encontrada");
    if (current.status !== "pending" && current.status !== "queued") throw new ValidationError("Solo se puede cancelar una solicitud pendiente o en cola");
    const cancelled = await this.ledger.cancel(
      id,
      { id: user.id, allowedServerIds: user.allowedServerIds },
      canReviewAny && current.requestedBy !== user.id,
    );
    if (!cancelled) throw new MissingEntityError("La solicitud ya fue revisada");
    await this.repository.addAudit(user.id, "operation.cancelled", "operation", id, {
      operationId: current.operationId,
      serverId: current.serverId,
      requestedBy: current.requestedBy,
    });
    await this.notifyOperation("operation.cancelled", cancelled, { actorId: user.id });
    return this.redactOperation(cancelled);
  }

  async retryOperation(user: User, id: string): Promise<OperationRequest> {
    this.require(user, "actions:request");
    const canReviewAny = can(user, "actions:approve");
    const original = await this.repository.getOperation(id, {
      allowedServerIds: user.allowedServerIds,
      ...(canReviewAny ? {} : { requestedBy: user.id }),
    });
    if (!original) throw new MissingEntityError("Solicitud de operación no encontrada");
    if (original.status !== "failed") throw new ValidationError("Solo se pueden reintentar operaciones fallidas");
    if (!original.justification || !original.ticket) {
      throw new ValidationError("La solicitud original no tiene justificación y ticket completos; crea una nueva solicitud");
    }
    let params: Record<string, unknown>;
    try {
      if (!original.paramsJson || typeof original.paramsJson !== "string") throw new Error("paramsJson inválido");
      const parsedOriginal = JSON.parse(original.paramsJson) as unknown;
      if (!parsedOriginal || typeof parsedOriginal !== "object" || Array.isArray(parsedOriginal)) throw new Error("paramsJson inválido");
      params = revealOperationParams(
        getOperationDefinition(original.operationId)?.secretParams,
        parsedOriginal as Record<string, unknown>,
      );
    } catch {
      throw new ValidationError("La solicitud original no tiene parámetros válidos");
    }
    const created = await this.requestOperation(user, {
      operationId: original.operationId,
      serverId: original.serverId,
      params,
      justification: original.justification,
      ticket: original.ticket,
      breakGlass: original.breakGlass,
    });
    await this.repository.addAudit(user.id, "operation.retry.requested", "operation", created.id, {
      operationId: created.operationId,
      serverId: created.serverId,
      retryOf: original.id,
    });
    return created;
  }

  async rejectOperation(user: User, id: string): Promise<OperationRequest> {
    this.require(user, "actions:approve");
    const current = await this.repository.getOperation(id, { allowedServerIds: user.allowedServerIds });
    if (!current || current.status !== "pending") throw new MissingEntityError("Solicitud pendiente no encontrada");
    if (current.requestedBy === user.id) throw new AccessError("La persona que solicitó el cambio no puede aprobarlo");
    const decided = await this.ledger.decide(id, { id: user.id, allowedServerIds: user.allowedServerIds }, "rejected");
    if (!decided) throw new MissingEntityError("La solicitud ya fue revisada");
    await this.repository.addAudit(user.id, "operation.rejected", "operation", id, {
      operationId: current.operationId,
      serverId: current.serverId,
    });
    await this.notifyOperation("operation.rejected", decided, { actorId: user.id });
    return this.redactOperation(decided);
  }

  async processNextQueuedOperation(workerId: string, now = new Date()): Promise<boolean> {
    return this.operationQueue.processNext(workerId, async (operation) => {
      if (this.realtime) {
        publishOperationEvent(this.realtime, "operation.running", { ...operation, status: "running" }, { status: "running" });
      }
      const outcome = await this.executeClaimedOperation(operation);
      const willRetry = outcome.status === "failed" && outcome.retryable && operation.attempts < operation.maxAttempts;
      const event = outcome.status === "succeeded" ? "operation.succeeded" : willRetry ? "operation.retry.scheduled" : "operation.failed";
      await this.notifyOperation(event, operation, {
        status: outcome.status === "succeeded" ? "succeeded" : willRetry ? "queued" : "failed",
      });
      return outcome;
    }, now);
  }

  private async executeClaimedOperation(operation: OperationRequest): Promise<OperationExecutionOutcome> {
    const failed = (message: string, audit: OperationAuditDetails, retryable = false, errorSummary = message): OperationExecutionOutcome => ({
      status: "failed",
      result: serializeOperationResult({
        operationId: operation.operationId,
        auditRef: `operation:${operation.id}`,
        status: "failed",
        error: message,
      }, DEFAULT_OPERATION_MAX_OUTPUT_BYTES),
      audit,
      retryable,
      errorSummary,
    });
    const baseAudit: OperationAuditDetails = { operationId: operation.operationId, serverId: operation.serverId, rollback: "not_attempted" };
    const definition = getOperationDefinition(operation.operationId);
    if (!definition) return failed("Operación no soportada", baseAudit);
    const server = await this.repository.getServer(operation.serverId);
    if (!server) return failed("Servidor no encontrado", baseAudit);
    let connector: ServerConnector;
    let credentials: ServerCredentials;
    try {
      connector = this.operationConnector(server, definition);
      credentials = this.credentials(server.credentialCiphertext);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      console.error(`Fallo al preparar ejecución de operación (${definition.id}) con ${server.host}: ${detail.slice(0, 400)}`);
      return failed("No se pudo preparar la ejecución", baseAudit, false, "No se pudo preparar la ejecución");
    }
    let rawParams: unknown;
    try {
      rawParams = JSON.parse(operation.paramsJson) as unknown;
    } catch {
      return failed("Parámetros inválidos", baseAudit);
    }
    if (!rawParams || typeof rawParams !== "object" || Array.isArray(rawParams)) {
      return failed("Parámetros inválidos", baseAudit);
    }
    try {
      rawParams = revealOperationParams(definition.secretParams, rawParams as Record<string, unknown>);
    } catch {
      return failed("Parámetros inválidos", baseAudit);
    }
    const parsed = parseControlledOperationParams(definition, rawParams);
    if (!parsed.success) return failed("Parámetros inválidos", baseAudit);
    const params = parsed.params;
    const context = { connector, server, credentials, params };
    const summary = (definition.summarize as (value: Record<string, unknown>) => string)(params);
    let requestedValue: OperationStateValue = definition.requestedValue(params);
    const timeoutMs = Math.min(definition.timeoutMs, config.operationTimeoutMs);
    let previousValue: OperationStateValue | undefined;
    let previousSnapshot: unknown;
    let target = "";
    let rollback: "not_needed" | "not_supported" | "succeeded" | "failed" = "not_needed";
    try {
      const before = await withTimeout(
        definition.readState(context),
        timeoutMs,
        "Tiempo de lectura del estado inicial agotado",
      );
      definition.validateState?.(before, context);
      requestedValue = definition.requestedValue(params, before.value);
      previousValue = before.value;
      previousSnapshot = before.snapshot;
      target = before.target;
      await withTimeout(
        definition.apply(context, requestedValue, { revert: false }),
        timeoutMs,
        "Tiempo de ejecución de la operación agotado",
      );
      const after = await withTimeout(
        definition.readState(context),
        timeoutMs,
        "Tiempo de verificación de la operación agotado",
      );
      target = after.target;
      if (after.value !== requestedValue) throw new Error("La verificación posterior no coincide con el estado solicitado");
      const result = {
        operationId: definition.id,
        auditRef: `operation:${operation.id}`,
        status: "succeeded",
        summary,
        target,
        changes: { before: previousValue, requested: requestedValue, observed: after.value },
        before: previousValue,
        requested: requestedValue,
        observed: after.value,
        verified: true,
        ...(typeof after.value === "boolean" ? { enabled: after.value } : {}),
        ...(definition.resultExtras ? definition.resultExtras(after) : {}),
      };
      return {
        status: "succeeded",
        result: serializeOperationResult(result, definition.maxOutputBytes),
        audit: { operationId: definition.id, serverId: operation.serverId, target, verified: true },
      };
    } catch (error) {
      if (previousValue !== undefined) {
        if (definition.supportsRollback) {
          try {
            await withTimeout(
              definition.apply(context, previousValue, { revert: true, snapshot: previousSnapshot }),
              timeoutMs,
              "Tiempo de rollback de la operación agotado",
            );
            rollback = "succeeded";
          } catch {
            rollback = "failed";
          }
        } else {
          rollback = "not_supported";
        }
      }
      const detail = error instanceof Error ? error.message : String(error);
      let safeDetail = detail.replace(/[\u0000-\u001f\u007f]+/g, " ").trim().slice(0, 300);
      for (const field of definition.secretParams ?? []) {
        const secret = params[field];
        if (typeof secret === "string" && secret.length >= 4) {
          safeDetail = safeDetail.split(secret).join("[redacted]");
        }
      }
      console.error(`Fallo al ejecutar operación (${definition.id}) con ${server.host}: ${safeDetail.slice(0, 400)}`);
      return {
        status: "failed",
        result: serializeOperationResult({
          operationId: definition.id,
          auditRef: `operation:${operation.id}`,
          status: "failed",
          summary,
          target,
          changes: {
            before: previousValue ?? null,
            requested: requestedValue,
            observed: null,
          },
          before: previousValue ?? null,
          requested: requestedValue,
          error: "No se pudo completar la operación",
          ...(safeDetail ? { errorDetail: safeDetail } : {}),
          rollback,
        }, definition.maxOutputBytes),
        audit: {
          operationId: definition.id,
          serverId: operation.serverId,
          target: target || null,
          rollback,
        },
        retryable: false,
        errorSummary: `No se pudo completar la operación (rollback: ${rollback})`,
      };
    }
  }


}
