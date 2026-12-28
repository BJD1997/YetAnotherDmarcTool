import { useQuery, useQueryClient } from "@tanstack/react-query";

import { api, ApiError, setShownOrganization } from "../api/client";
import type { AdminMe, CurrentUser } from "../api/types";
import { queryKeys } from "./queryKeys";

export function useCurrentUser() {
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: queryKeys.currentUser,
    queryFn: async () => {
      try {
        const user = await api.get<CurrentUser>("/auth/me");
        setShownOrganization(user.organization_id);
        return user;
      }
      catch (error) {
        if (!(error instanceof ApiError && error.status === 401)) throw error;
        setShownOrganization(null);
        return null;
      }
    },
    retry: false,
  });
  return { ...query, refreshUser: () => queryClient.invalidateQueries({ queryKey: queryKeys.currentUser }) };
}

// "choose": the browser holds both a break-glass session and an operator
// org's session, and no choice between them has been made yet (409).
export function useCurrentAdmin() {
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: queryKeys.admin.currentUser,
    queryFn: async (): Promise<AdminMe | "choose" | null> => {
      try { return await api.get<AdminMe>("/admin/me"); }
      catch (error) {
        if (error instanceof ApiError && error.status === 401) return null;
        if (error instanceof ApiError && error.status === 409) return "choose";
        throw error;
      }
    },
    retry: false,
  });
  return { ...query, refreshAdmin: () => queryClient.invalidateQueries({ queryKey: queryKeys.admin.currentUser }) };
}
