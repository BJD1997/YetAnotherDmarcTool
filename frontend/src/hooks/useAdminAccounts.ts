import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { queryKeys } from "./queryKeys";
import type { UnlockState } from "./useUnlock";

export interface AdminAccount {
  id: string;
  email: string;
  created_at: string;
  is_you: boolean;
  // Has set a password and 2FA.
  ready: boolean;
  has_passkey: boolean;
}

export interface AdminAccounts extends UnlockState { accounts: AdminAccount[] }
export interface SetupLink { email: string; setup_link: string }

const PATH = "/admin/accounts";

export function useAdminAccounts() {
  return useQuery({ queryKey: queryKeys.admin.accounts, queryFn: () => api.get<AdminAccounts>(PATH) });
}

export function useAdminAccountActions() {
  const queryClient = useQueryClient();
  // Also after an error: the unlock may have run out.
  const onSettled = () => queryClient.invalidateQueries({ queryKey: queryKeys.admin.accounts });
  return {
    add: useMutation({ mutationFn: (email: string) => api.post<SetupLink>(PATH, { email }), onSettled }),
    reset: useMutation({ mutationFn: (id: string) => api.post<SetupLink>(`${PATH}/${encodeURIComponent(id)}/reset`), onSettled }),
    remove: useMutation({ mutationFn: (id: string) => api.delete(`${PATH}/${encodeURIComponent(id)}`), onSettled }),
  };
}
