import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { TeamMember } from "../api/types";
import { queryKeys } from "./queryKeys";
import { useCursorPage } from "./useCursorPage";

export type MspAccess = "always" | "ask" | "off";

export interface MspCustomer {
  id: string;
  name: string;
  // What the customer chose: always, approve each visit, or not at all.
  access: MspAccess;
  // Your own request to visit, when they approve each one.
  request: "waiting" | "approved" | "refused" | null;
  // Set while their domains need no DNS verification.
  verification_off_until?: string | null;
}

export interface MspVisit {
  id: string;
  email: string;
  msp_name: string;
  role: "admin" | "engineer" | "viewer";
  ip_address: string | null;
  started_at: string;
  // null while it's running.
  ended_at: string | null;
}

export interface MspRequest {
  id: string;
  email: string;
  msp_name: string;
  reason: string;
  created_at: string;
}

export interface MspEvent {
  id: string;
  created_at: string;
  customer: string;
  email: string;
  kind: "access" | "view" | "change";
  action: string;
  subject: string;
  details: string;
  result: "ok" | "refused" | "failed" | "started";
  ip_address: string | null;
}

interface MspEventsPage { events: MspEvent[]; has_more: boolean }

export function useMspCustomers() {
  return useQuery({
    queryKey: queryKeys.msp.customers,
    queryFn: () => api.get<MspCustomer[]>("/msp/customers"),
    refetchInterval: (query) => (query.state.data?.some((c) => c.request === "waiting") ? 20_000 : false),
  });
}

export function useAskAccess() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) => api.post(`/msp/customers/${id}/request`, { reason }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: queryKeys.msp.customers }),
  });
}

// days: 1, 7, 14 or 30; null turns verification back on.
export function useSetVerification() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, days }: { id: string; days: number | null }) =>
      api.put(`/msp/customers/${id}/verification`, { off_for_days: days }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: queryKeys.msp.customers }),
  });
}

// A full page load after both: nothing of the other organization stays in memory.
export function useOpenCustomer() {
  return useMutation({
    mutationFn: (id: string) => api.post(`/msp/customers/${id}/open`),
    onSuccess: () => window.location.assign("/"),
  });
}

export function useLeaveCustomer() {
  return useMutation({
    mutationFn: () => api.post("/msp/leave"),
    onSuccess: () => window.location.assign("/customers"),
  });
}

export function useMspAccess() {
  return useQuery({
    queryKey: queryKeys.msp.access,
    queryFn: () => api.get<{ access: MspAccess; verification_off_until?: string | null; requests: MspRequest[]; visits: MspVisit[] }>("/msp/access"),
    refetchInterval: 30_000,
  });
}

function useAccessChange<T>(mutationFn: (value: T) => Promise<unknown>) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn,
    onSettled: () =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.msp.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.notifications }),
      ]),
  });
}

export function useSetMspAccess() {
  return useAccessChange((access: MspAccess) => api.put("/msp/access", { access }));
}

export function useDecideRequest() {
  return useAccessChange(({ id, approve }: { id: string; approve: boolean }) =>
    api.post(`/msp/requests/${id}/decide`, { approve }),
  );
}

// endpoint: "/msp/log" (an MSP's own staff, at every customer) or
// "/msp/access/log" (the customer's side).
export function useMspEvents(endpoint: string, filters: string) {
  return useCursorPage<MspEventsPage>(
    queryKeys.msp.log(`${endpoint}?${filters}`),
    (cursor) => {
      const qs = new URLSearchParams(filters);
      if (cursor) qs.set("before_id", cursor);
      return api.get<MspEventsPage>(`${endpoint}?${qs.toString()}`);
    },
    (lastPage) => (lastPage.has_more ? lastPage.events[lastPage.events.length - 1]?.id : undefined),
  );
}

export function useSetStaffRole(onError: (error: Error) => void) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ member, role }: { member: TeamMember; role: string | null }) => api.put(`/msp/staff/${member.id}`, { role }),
    onError,
    onSettled: () => queryClient.invalidateQueries({ queryKey: queryKeys.users.all }),
  });
}
