import type { MinMessagesToEnforce } from "./types";
export interface DmarcCurrentRecord {
  raw: string;
  tags: Record<string, string>;
}

export type RuaDestinationStatus =
  | "not_configured"
  | "lookup_error"
  | "no_rua"
  | "points_elsewhere"
  | "correct"
  | "no_mailbox";

export interface RuaDestination {
  status: RuaDestinationStatus;
  current_targets: string[];
}

export type DmarcPolicy = "none" | "quarantine" | "reject";

export interface PolicyRecommendation {
  policy: DmarcPolicy;
  // RFC 9989 (DMARCbis) — policy for subdomains that don't exist in DNS at
  // all, distinct from sp= (subdomains that exist but lack their own DMARC
  // record). null means "inherit sp=/p=", same default behavior as leaving
  // sp= unset.
  np: DmarcPolicy | null;
  reasoning: string;
  blocked: boolean;
  blocking_reason: string | null;
}

// The policy a domain without a record of its own gets from its parent
// today — the parent may be outside this organization.
export interface InheritedPolicy {
  from_domain: string;
  policy: DmarcPolicy | null;
  tag: "p" | "sp";
  rua: string[];
}

export interface PolicyBuilderData {
  current_record: DmarcCurrentRecord | null;
  current_record_lookup_error: boolean;
  rua_destination: RuaDestination;
  // The report destination: the org's own mailbox, else the domain's hosted address.
  org_mailbox_address: string | null;
  hosted_report_address: string | null;
  has_own_mailbox: boolean;
  policy_stability_days: number;
  recommendation: PolicyRecommendation;
  inherited_policy: InheritedPolicy | null;
  min_messages: MinMessages;
}

export interface MinMessages {
  /** What applies to this domain: its override, else the organization's. */
  value: number;
  total: number;
  domain_override: MinMessagesToEnforce | null;
  organization_default: number;
}
