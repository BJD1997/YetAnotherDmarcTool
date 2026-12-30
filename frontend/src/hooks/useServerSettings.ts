import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { queryKeys } from "./queryKeys";
import type { UnlockState } from "./useUnlock";

export type SettingValue = string | number | boolean | null;

export interface ServerSettingField {
  key: string;
  env_name: string;
  kind: "text" | "number" | "boolean" | "choice";
  options: string[] | null;
  secret: boolean;
  // Always null for a secret: is_set says whether there is one.
  value: SettingValue;
  is_set: boolean;
  source: "environment" | "saved" | "default";
}

export type SectionId = "microsoft" | "google" | "report_mailbox" | "cloudflare" | "instance";

export interface ServerSettingsSection {
  id: SectionId;
  testable: boolean;
  fields: ServerSettingField[];
}

export interface ServerSettings extends UnlockState {
  locked: boolean;
  wizard_done: boolean;
  // While FERNET_KEY has an older key next to the new one.
  key_rotation?: { remaining: number; unreadable: number } | null;
  redirect_uris: { entra_mail: string; entra_sso: string; google_sso: string };
  sections: ServerSettingsSection[];
  changes: { changed_at: string; actor_email: string; ip_address: string | null; env_name: string; action: "set" | "cleared" }[];
}

export interface TestResult { name: string; ok: boolean; message: string }

const PATH = "/admin/server-settings";

export function useServerSettings() {
  return useQuery({ queryKey: queryKeys.admin.serverSettings, queryFn: () => api.get<ServerSettings>(PATH), staleTime: 60_000 });
}

export function useServerSettingsActions() {
  const queryClient = useQueryClient();
  const refresh = () => queryClient.invalidateQueries({ queryKey: queryKeys.admin.serverSettings });
  return {
    save: useMutation({
      mutationFn: ({ section, values }: { section: SectionId; values: Record<string, SettingValue> }) =>
        api.put<ServerSettings>(`${PATH}/${section}`, { values }),
      onSuccess: (data) => { markChangesSeen(data); queryClient.setQueryData(queryKeys.admin.serverSettings, data); },
      // The unlock may have run out.
      onError: refresh,
    }),
    test: useMutation({
      mutationFn: (section: SectionId) => api.post<{ results: TestResult[] }>(`${PATH}/${section}/test`),
    }),
    outboundAddresses: useMutation({
      mutationFn: () => api.post<{ addresses: string[]; tries: number; may_change: boolean }>(`${PATH}/outbound-addresses`),
    }),
    finishWizard: useMutation({ mutationFn: () => api.post(`${PATH}/wizard-done`), onSuccess: refresh }),
  };
}

// The console marks changes made since this browser last opened the page.
const SEEN_KEY = "yadt.serverSettings.lastSeenChange";

export function hasUnseenChanges(settings: ServerSettings | undefined): boolean {
  const latest = settings?.changes[0]?.changed_at;
  return !!latest && latest > (localStorage.getItem(SEEN_KEY) ?? "");
}

export function markChangesSeen(settings: ServerSettings) {
  const latest = settings.changes[0]?.changed_at;
  if (latest) localStorage.setItem(SEEN_KEY, latest);
}

export function valueOf(settings: ServerSettings, key: string): ServerSettingField | undefined {
  return settings.sections.flatMap((s) => s.fields).find((f) => f.key === key);
}

// Nothing yet that could bring in a report.
export function needsSetup(settings: ServerSettings | undefined): boolean {
  if (!settings || settings.wizard_done || settings.locked) return false;
  return !["hosted_reports_mailbox_address", "entra_mail_client_id", "google_mail_service_account_json"].some(
    (key) => valueOf(settings, key)?.is_set,
  );
}
