import type { SectionId } from "../../hooks/useServerSettings";

const WIKI = "https://github.com/BJD1997/YetAnotherDmarcTool/wiki";

export const SECTION_TEXT: Record<SectionId, { title: string; hint: string; docs: string }> = {
  microsoft: {
    title: "Microsoft 365",
    hint: "Two apps from your Entra admin center: one reads report mailboxes, the other lets people sign in with Microsoft.",
    docs: `${WIKI}/Configuration-Reference`,
  },
  google: {
    title: "Google Workspace",
    hint: "An OAuth client for signing in with Google, and a service account that reads report mailboxes.",
    docs: `${WIKI}/Connecting-a-Google-Workspace-Mailbox`,
  },
  report_mailbox: {
    title: "Report mailbox",
    hint: "One mailbox of yours that receives reports for every organization, each at its own address. Without it, an organization needs a mailbox of its own before it gets any reports.",
    docs: `${WIKI}/Configuration-Reference`,
  },
  cloudflare: {
    title: "Cloudflare",
    hint: "Creates DNS records in a zone of yours: the one that lets your report mailbox receive reports for other domains, and the hosted DMARC records of Protection. Only needed when that zone is on Cloudflare.",
    docs: `${WIKI}/Configuration-Reference`,
  },
  instance: {
    title: "This server",
    hint: "Settings about the server itself.",
    docs: `${WIKI}/Configuration-Reference`,
  },
};

export const FIELD_TEXT: Record<string, { label: string; help?: string; multiline?: boolean; options?: Record<string, string> }> = {
  entra_mail_client_id: { label: "Mail access app: client ID" },
  entra_mail_client_secret: { label: "Mail access app: client secret", help: "The secret's value, not its ID." },
  entra_sso_client_id: { label: "Sign-in app: client ID" },
  entra_sso_client_secret: { label: "Sign-in app: client secret", help: "The secret's value, not its ID." },
  google_sso_client_id: { label: "Sign-in: client ID" },
  google_sso_client_secret: { label: "Sign-in: client secret" },
  google_mail_service_account_json: {
    label: "Service account key",
    help: "Paste the whole JSON key file.",
    multiline: true,
  },
  hosted_reports_source: {
    label: "Mailbox type",
    options: { microsoft: "Microsoft 365", google: "Google Workspace", imap: "Another mail server (IMAP)" },
  },
  hosted_reports_mailbox_address: {
    label: "Mailbox address",
    help: "The mailbox's own address, without a + part. Its mail server has to support plus addresses, like reports+abc@example.com: each organization gets one on this domain.",
  },
  hosted_reports_tenant_id: { label: "Microsoft tenant", help: "The tenant ID or a domain of the tenant the mailbox is in." },
  hosted_reports_imap_host: { label: "IMAP server" },
  hosted_reports_imap_port: { label: "Port" },
  hosted_reports_imap_security: { label: "Encryption", options: { ssl: "TLS (port 993)", starttls: "STARTTLS (port 143)" } },
  hosted_reports_imap_username: { label: "Username" },
  hosted_reports_imap_password: { label: "Password" },
  hosted_reports_imap_folder: { label: "Folder" },
  hosted_reports_imap_processed_folder: { label: "Folder for read reports" },
  hosted_reports_imap_authserv_id: {
    label: "Mail server ID",
    help: "The first word of the Authentication-Results header your mail server adds. No report is read without it. Test shows the one it finds.",
  },
  cloudflare_zone_id: { label: "Zone ID" },
  cloudflare_api_token: { label: "API token", help: "Give it only DNS edit rights, for this one zone." },
  hosted_dmarc_domain: {
    label: "Domain for hosted DMARC records",
    help: "Protection: a customer points _dmarc at a name under this domain. It has to be in the zone above. Empty: the report mailbox's domain.",
  },
  require_admin_passkey: { label: "Require a passkey for platform admin accounts" },
  security_contact_email: { label: "Security contact", help: "Shown in /.well-known/security.txt. Leave empty to have no such page." },
  mta_sts_policy_hostname: { label: "MTA-STS host name", help: "Serves your own domain's MTA-STS policy, for example mta-sts.example.com." },
  mta_sts_policy_body: { label: "MTA-STS policy", multiline: true },
  msp_mode: {
    label: "MSP mode",
    help: "Staff of your operator organization can open customer organizations that allow it. Existing organizations start with access off, new ones with access on.",
  },
  mask_sign_in_ips: { label: "Hide part of the IP address in the sign-in log" },
  update_check_enabled: { label: "Check for new versions" },
};

// Fields that only matter for one mailbox type.
export function fieldApplies(key: string, source: unknown): boolean {
  if (key === "hosted_reports_tenant_id") return source === "microsoft";
  if (key.startsWith("hosted_reports_imap_")) return source === "imap";
  return true;
}
