import { useCallback } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { confirmWithPasskey } from "../api/passkeys";
import { queryKeys } from "./queryKeys";

// Confirming it's you opens server settings and admin accounts together.
export interface UnlockState {
  unlock_with: { password: boolean; passkey: boolean };
  unlocked_until: string | null;
}

export function useUnlock() {
  const queryClient = useQueryClient();
  const refresh = useCallback(async () => {
    await Promise.all([queryKeys.admin.serverSettings, queryKeys.admin.accounts].map((queryKey) => queryClient.invalidateQueries({ queryKey })));
  }, [queryClient]);
  return {
    refresh,
    withPassword: useMutation({
      mutationFn: (body: { password: string; code: string }) => api.post("/admin/confirm", body), onSuccess: refresh,
    }),
    withPasskey: useMutation({ mutationFn: confirmWithPasskey, onSuccess: refresh }),
    end: useMutation({ mutationFn: () => api.post("/admin/confirm/end"), onSuccess: refresh }),
  };
}
