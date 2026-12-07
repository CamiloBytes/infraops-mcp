import { AsyncLocalStorage } from "node:async_hooks";
import type { User } from "../types/domain.js";

export const graphqlUserContext = new AsyncLocalStorage<User | undefined>();

export interface GraphqlContext {
  user: User | undefined;
}
