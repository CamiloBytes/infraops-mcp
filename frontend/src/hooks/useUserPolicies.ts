import type { FormEvent } from "react";
import type { PublicUser } from "@infraops/contracts";
import { ApiError, gql } from "../api";
import { useQuery } from "./useQuery";
import { useRevision, type SessionFeedback } from "./useRevision";

const query = "query { users { id email displayName role provider allowedServerIds permissionOverridesJson } }";

export function useUserPolicies(enabled: boolean, currentUserId: string, onPolicyChange: () => void, feedback: SessionFeedback) {
  const { onExpired, handleError, showToast } = feedback;
  const [revision, refresh] = useRevision();
  const result = useQuery<{ users: PublicUser[] }>(query, enabled, revision, onExpired);

  async function save(event: FormEvent<HTMLFormElement>, user: PublicUser) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const role = form.get("role");
    if (typeof role !== "string") return;
    const allowedServerIds = form.get("allServers") === "on" ? null : form.getAll("servers").map(String);
    let permissionOverridesJson: string;
    try {
      permissionOverridesJson = JSON.stringify(JSON.parse(String(form.get("overrides") ?? "{}")));
    } catch {
      handleError(new ApiError("Las excepciones deben ser JSON válido", "BAD_USER_INPUT"));
      return;
    }
    try {
      await gql(`mutation($id: ID!, $role: Role!, $allowedServerIds: [ID!], $permissionOverridesJson: String!) {
        updateUserPolicy(id: $id, role: $role, allowedServerIds: $allowedServerIds, permissionOverridesJson: $permissionOverridesJson) { id }
      }`, { id: user.id, role, allowedServerIds, permissionOverridesJson });
      showToast("Permisos actualizados");
      if (user.id === currentUserId) onPolicyChange();
      else refresh();
    } catch (error) { handleError(error); }
  }

  return { result, refresh, save };
}
