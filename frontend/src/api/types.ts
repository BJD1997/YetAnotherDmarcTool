export interface CurrentUser {
  id: string;
  email: string;
  display_name: string | null;
  role: "org_admin" | "member";
  auth_method: "entra" | "local" | "google" | "oidc";
  // The organization's one break-glass account (local, org admin).
  is_break_glass: boolean;
  organization_id: string;
  // The organization requires a passkey and this account has none yet.
  needs_passkey?: boolean;
  // MSP staff working in a customer's organization: organization_id is the
  // customer's then.
  visiting?: { name: string; role: "admin" | "engineer" | "viewer" } | null;
  msp_role?: "admin" | "engineer" | "viewer" | null;
}

export interface EntraConsentUrls {
  mail_access_consent_url: string;
  sso_consent_url: string;
}

export type SpfAllQualifierMode = "strict" | "conditional";

export type ReportSenderCheck = "standard" | "strict" | "off";

export type RatingWindowDays = 30 | 60 | 90 | 180;
export type MinMessagesToEnforce = 10 | 25 | 50 | 100;
export const MIN_MESSAGES_CHOICES: MinMessagesToEnforce[] = [10, 25, 50, 100];

export interface Organization {
  id: string;
  name: string;
  status: "active" | "suspended";
  entra_tenant_id: string | null;
  sign_in_provider: "none" | "microsoft" | "google" | "oidc";
  is_operator: boolean;
  msp_mode?: boolean;
  spf_all_qualifier_mode: SpfAllQualifierMode;
  report_sender_check: ReportSenderCheck;
  rating_window_days: RatingWindowDays;
  min_messages_to_enforce: MinMessagesToEnforce;
  // null = not answered yet (org admins get asked once).
  ask_ai_enabled: boolean | null;
  // Local accounts need a passkey.
  require_passkey?: boolean;
  passkeys_available?: boolean;
  is_demo_read_only: boolean;
  entra_consent_urls: EntraConsentUrls | null;
  // A Microsoft 365 report mailbox can be connected (with a test sign-in
  // when the organization doesn't sign in with Microsoft).
  microsoft_mailbox_available: boolean;
  // A Google Workspace mailbox can be connected: the service account's
  // client ID and scope for the Workspace admin's domain-wide delegation.
  google_mailbox: { client_id: string; scope: string } | null;
}

export type DomainMailProfile = "sends_mail" | "receive_only" | "parked";

export interface Domain {
  id: string;
  name: string;
  parent_domain_id: string | null;
  notes: string | null;
  is_active: boolean;
  created_at: string;
  verification_status: "pending" | "verified";
  // Verified, but nobody proved who controls it (MSP mode).
  added_without_verification?: boolean;
  verified_at: string | null;
  ownership_recheck_deadline: string | null;
  verification_token: string;
  verification_record_name: string;
  mail_profile: DomainMailProfile;
  min_messages_to_enforce: MinMessagesToEnforce | null;
  hosted_report_address: string | null;
  protection_mode?: "off" | "shadow" | "live";
}

export interface VerifyDomainResponse {
  verified: boolean;
  domain: Domain;
}

export interface DetectedDomain {
  name: string;
  report_count: number;
  message_volume: number;
  relationship: "apex" | "subdomain_of_registered" | "subdomain_of_detected";
  suggested_parent_id: string | null;
  suggested_parent_name: string | null;
}

export interface AdminMe {
  id: string;
  email: string;
  auth_type: "local" | "operator_org";
  organization_name: string | null;
  // The browser also holds the other kind of admin sign-in.
  can_switch: boolean;
  needs_passkey?: boolean;
}

export interface AdminSessionOptions {
  local: { email: string; organization_name: null } | null;
  operator_org: { email: string; organization_name: string } | null;
}

export interface TeamMember {
  id: string;
  email: string;
  display_name: string | null;
  role: "org_admin" | "member";
  status: "active" | "disabled";
  auth_method: "entra" | "local" | "google" | "oidc";
  is_break_glass: boolean;
  mfa_enrolled: boolean;
  last_login_at: string | null;
  // Nobody can sign in with it any more (an account of a provider the
  // organization no longer uses, or a disabled local account).
  removable: boolean;
  msp_role?: "admin" | "engineer" | "viewer" | null;
}
