import type { OperationRequest, OperationStatus } from "../types/domain.js";
import type { ActionActor, InfrastructureRepository } from "../interfaces/infrastructure-repository.js";

/**
 * Port transaccional para las transiciones de aprobación/cancelación de una
 * operación. El adapter Prisma usa `FOR UPDATE`; los tests pueden usar un
 * adapter en memoria sin reimplementar la aritmética de aprobaciones.
 */
export interface OperationLedger {
  decide(
    id: string,
    actor: ActionActor,
    decision: Extract<OperationStatus, "approved" | "rejected">,
    options?: { maxAttempts?: number },
  ): Promise<OperationRequest | null>;
  cancel(id: string, actor: ActionActor, allowAnyRequester: boolean): Promise<OperationRequest | null>;
}

export class RepositoryOperationLedger implements OperationLedger {
  constructor(private readonly repository: Pick<InfrastructureRepository, "decideOperation" | "cancelOperation">) {}

  decide(
    id: string,
    actor: ActionActor,
    decision: Extract<OperationStatus, "approved" | "rejected">,
    options?: { maxAttempts?: number },
  ): Promise<OperationRequest | null> {
    return this.repository.decideOperation(id, actor, decision, options);
  }

  cancel(id: string, actor: ActionActor, allowAnyRequester: boolean): Promise<OperationRequest | null> {
    return this.repository.cancelOperation(id, actor, allowAnyRequester);
  }
}
