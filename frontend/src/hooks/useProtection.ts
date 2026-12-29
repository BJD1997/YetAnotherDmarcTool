import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";

import { api } from "../api/client";
import type { PolicyChange, PolicyChangesPage, ProtectionAnalysis, ProtectionMode, ReviewRequest } from "../api/protection";
import type { Domain } from "../api/types";
import { queryKeys } from "./queryKeys";
import { useCursorPage } from "./useCursorPage";

export function useProtection(domainId: string, enabled = true) {
  return useQuery({
    queryKey: queryKeys.protection.analysis(domainId),
    queryFn: () => api.get<ProtectionAnalysis>(`/domains/${domainId}/protection`),
    enabled,
  });
}

export function usePolicyChanges(domainId: string, enabled = true) {
  return useCursorPage(
    queryKeys.protection.changes(domainId),
    (beforeId) =>
      api.get<PolicyChangesPage>(`/domains/${domainId}/protection/changes${beforeId ? `?before_id=${beforeId}` : ""}`),
    (last) => (last.has_more ? last.changes[last.changes.length - 1]?.id : undefined),
    { enabled },
  );
}

function isAnalysis(value: unknown): value is ProtectionAnalysis {
  return !!value && typeof value === "object" && "decision" in value && "senders" in value;
}

// Shows the analysis a route answered with; asks for it again otherwise.
function showAnalysis(queryClient: QueryClient, domainId: string, result: unknown) {
  if (isAnalysis(result)) {
    queryClient.setQueryData(queryKeys.protection.analysis(domainId), result);
  } else {
    void queryClient.invalidateQueries({ queryKey: queryKeys.protection.analysis(domainId), exact: true });
  }
  void queryClient.invalidateQueries({ queryKey: queryKeys.protection.changes(domainId) });
}

export function useSetProtectionMode(domainId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (protection_mode: ProtectionMode) => api.patch<Domain>(`/domains/${domainId}`, { protection_mode }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.domains.detail(domainId), exact: true });
      void queryClient.invalidateQueries({ queryKey: queryKeys.domains.all, exact: true });
      showAnalysis(queryClient, domainId, null);
    },
  });
}

export function useReviewSender(domainId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (body: ReviewRequest) => api.put<ProtectionAnalysis>(`/domains/${domainId}/protection/reviews`, body),
    onSuccess: (result) => showAnalysis(queryClient, domainId, result),
  });
}

export function useRefreshProtection(domainId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<unknown>(`/domains/${domainId}/protection/refresh`),
    onSuccess: (result) => showAnalysis(queryClient, domainId, result),
  });
}

export function useCheckDelegation(domainId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<unknown>(`/domains/${domainId}/protection/delegation/check`),
    onSuccess: (result) => showAnalysis(queryClient, domainId, result),
  });
}

export function usePublishHostedRecord(domainId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (record: string) =>
      api.post<ProtectionAnalysis & { change?: PolicyChange }>(`/domains/${domainId}/protection/delegation/publish`, { record }),
    onSuccess: (result) => showAnalysis(queryClient, domainId, result),
    onError: () => showAnalysis(queryClient, domainId, null),
  });
}

export function useApplyChange(domainId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (changeId: string) => api.post<PolicyChange>(`/domains/${domainId}/protection/changes/${changeId}/apply`),
    // A refused or failed change is in the history too.
    onSettled: () => showAnalysis(queryClient, domainId, null),
  });
}

export function useStepBack(domainId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<unknown>(`/domains/${domainId}/protection/step-back`),
    onSettled: () => showAnalysis(queryClient, domainId, null),
  });
}
