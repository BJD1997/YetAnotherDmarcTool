// GET /domains/{id}/protection and its neighbours: see backend
// app/routers/protection.py and app/services/protection/.
import type { DmarcPolicy } from "./policyBuilder";

export type ProtectionMode = "off" | "shadow" | "live";

export type SenderVerdict = "yours" | "misconfigured" | "forwarded" | "forged" | "unexplained";

export type ReviewStatus = "approved" | "blocked" | "ignored" | "archived";

// Senders without a name of their own, taken together.
export const POOL_KEY = "pool:unnamed";

export interface ProtectionSender {
  key: string;
  name: string;
  // Type from the name map, e.g. "Marketing", "ISP".
  kind: string | null;
  // What named it: ptr, spf, dkim, pattern, ip.
  source: string;
  verdict: SenderVerdict;
  confidence: number | string | null;
  reasons: string[];
  fix: string | null;
  volume: number;
  passing: number;
  days_seen: number;
  first_day: string | null;
  last_day: string | null;
  quiet_days: number | null;
  ips: number;
}

/** First seen under the current strict policy, failing, not forged, not reviewed. */
export interface NewSender {
  key: string;
  name: string;
  verdict: SenderVerdict;
  first_day: string;
  // Messages that failed since the policy became strict.
  messages: number;
}

export interface PolicyImpactDay {
  day: string;
  real: number;
  forwarded: number;
  forged: number;
  unexplained: number;
}

/** What a policy would have done to the mail of the window. */
export interface PolicyImpact {
  real_hit: number;
  forwarded_hit: number;
  forged_blocked: number;
  unexplained_hit: number;
  by_day: PolicyImpactDay[];
}

export interface ProtectionDecision {
  action: "hold" | "step_up" | "step_back";
  policy: DmarcPolicy | null;
  reasons: string[];
}

export type DelegationStatus =
  | "ok"
  | "not_delegated"
  | "wrong_target"
  | "missing"
  | "lookup_failed"
  | "conflict"
  | "inconsistent";

export interface ProtectionDelegation {
  status: DelegationStatus | null;
  target: string | null;
  instruction: string | null;
  checked_at: string | null;
}

export interface PolicyChange {
  id: string;
  created_at: string;
  kind: "step_up" | "step_back";
  mode: "shadow" | "live";
  status: "proposed" | "applied" | "verified" | "failed" | "rolled_back";
  old_policy: string | null;
  new_policy: string | null;
  old_record: string | null;
  new_record: string | null;
  reasons: string[] | null;
  actor: string | null;
  error: string | null;
  applied_at: string | null;
  verified_at: string | null;
}

export interface PolicyChangesPage {
  changes: PolicyChange[];
  has_more: boolean;
}

export interface ProtectionAnalysis {
  domain: string;
  today: string;
  window_days: number;
  current_policy: DmarcPolicy | null;
  policy_since: string | null;
  counts: Partial<Record<SenderVerdict, { senders: number; messages: number }>>;
  senders: ProtectionSender[];
  policies: Partial<Record<"quarantine" | "reject", PolicyImpact>>;
  decision: ProtectionDecision;
  mode: ProtectionMode;
  dns_changes_enabled: boolean;
  has_dns_connection: boolean;
  published_record: { raw: string | null; lookup_failed: boolean };
  proposed_record: string | null;
  // Not sent by older servers.
  computed_at?: string | null;
  delegation?: ProtectionDelegation | null;
  latest_change?: PolicyChange | null;
  can_apply?: boolean;
  cannot_apply_reason?: string | null;
  // A step up made through YADT is in force and this person may undo it.
  can_step_back?: boolean;
  new_senders?: NewSender[];
  reviews?: Record<string, ReviewStatus>;
}

export interface ReviewRequest {
  sender_key: string;
  status: "approved" | "blocked" | null;
}
