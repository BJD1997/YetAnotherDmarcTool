import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { TeamMember } from "../api/types";
import { queryKeys } from "./queryKeys";

export interface MspCustomer {
  id: string;
  name: string;
  // The customer lets MSP staff in.
  access: boolean;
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

export function useMspCustomers() {
  return useQuery({ queryKey: queryKeys.msp.customers, queryFn: () => api.get<MspCustomer[]>("/msp/customers") });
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
    queryFn: () => api.get<{ allowed: boolean; visits: MspVisit[] }>("/msp/access"),
  });
}

export function useSetMspAccess() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (allowed: boolean) => api.put("/msp/access", { allowed }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: queryKeys.msp.access }),
  });
}

export function useSetStaffRole(onError: (error: Error) => void) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ member, role }: { member: TeamMember; role: string | null }) => api.put(`/msp/staff/${member.id}`, { role }),
    onError,
    onSettled: () => queryClient.invalidateQueries({ queryKey: queryKeys.users.all }),
  });
}
