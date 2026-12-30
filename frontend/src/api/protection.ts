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
  // Share of its own mail (0 to 1) that failed before the policy became strict, or fails now.
  baseline_rate?: number | null;
}

/** A real sender the current strict policy hits. */
export interface HitSender {
  key: string;
  name: string;
  // failing: it passed before. own_name: a server named in the domain. approved: somebody approved it.
  why: "failing" | "own_name" | "approved";
  // Messages hit in the last 30 days.
  messages: number;
  since: string;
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
  // Messages a month of real, unfixed senders the next policy would hit, and their names.
  expected_loss?: number | null;
  loss_senders?: string[];
}

export type DelegationStatus =
  | "ok"
  // The CNAME is right and the hosted record holds nothing: the domain has no DMARC record.
  | "empty"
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
  // Why the CNAME can't be created yet, or what a check just found.
  detail?: string | null;
  // After a check: whether the current record was copied to the hosted record.
  prepared?: boolean;
  // Before the CNAME exists: the record the hosted record has to hold first.
  copy_record?: string | null;
  // It is a first record: the domain has none.
  copy_first?: boolean;
  // Why there is no record to copy.
  copy_note?: string | null;
  // The hosted record holds it, read back.
  copied?: boolean;
  // Status "empty": the record to put back.
  recovery?: HostedRecovery | null;
}

export interface HostedRecovery {
  record: string | null;
  // seen: the last record YADT saw. reports: made from the newest report.
  source: "seen" | "reports" | null;
  seen_at: string | null;
  detail: string | null;
  can_publish: boolean;
}

export interface PolicyChange {
  id: string;
  created_at: string;
  // restore: a record put back at an empty hosted record.
  kind: "step_up" | "step_back" | "restore";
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
  // "reports": DNS showed no record or couldn't be asked, the reports say.
  policy_source?: "dns" | "reports" | null;
  counts: Partial<Record<SenderVerdict, { senders: number; messages: number }>>;
  senders: ProtectionSender[];
  policies: Partial<Record<"quarantine" | "reject", PolicyImpact>>;
  decision: ProtectionDecision;
  mode: ProtectionMode;
  dns_changes_enabled: boolean;
  has_dns_connection: boolean;
  // hosted_empty: no record, and the CNAME points at an empty hosted record.
  published_record: { raw: string | null; lookup_failed: boolean; hosted_empty?: boolean };
  proposed_record: string | null;
  // Not sent by older servers.
  computed_at?: string | null;
  delegation?: ProtectionDelegation | null;
  // False: the server has no hosted record settings.
  hosted_configured?: boolean;
  latest_change?: PolicyChange | null;
  can_apply?: boolean;
  cannot_apply_reason?: string | null;
  // A step up made through YADT is in force and this person may undo it.
  can_step_back?: boolean;
  new_senders?: NewSender[];
  attention?: HitSender[];
  reviews?: Record<string, ReviewStatus>;
}

export interface ReviewRequest {
  sender_key: string;
  status: "approved" | "blocked" | null;
}
