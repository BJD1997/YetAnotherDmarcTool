import type { CheckStatus } from "../../api/dnsChecks";
import type { Domain, DomainMailProfile } from "../../api/types";

export function VerificationBadge({ domain }: { domain: Domain }) {
  if (domain.added_without_verification) {
    return (
      <span className="badge badge--neutral" title="Works like a verified domain, but doesn't count for signing in or a Google mailbox until its DNS record is found.">
        added without verification
      </span>
    );
  }
  const verified = domain.verification_status === "verified";
  return <span className={`badge ${verified ? "badge--good" : "badge--warning"}`}>{verified ? "verified" : "unverified"}</span>;
}

export const MAIL_PROFILE_LABELS: Record<DomainMailProfile, string> = {
  sends_mail: "Sends mail",
  receive_only: "Receive-only",
  parked: "Not used for mail",
};

export function MailProfileSelect({
  value,
  onChange,
  className,
}: {
  value: DomainMailProfile;
  onChange: (value: DomainMailProfile) => void;
  className?: string;
}) {
  return (
    <select className={className ?? "input"} value={value} onChange={(e) => onChange(e.target.value as DomainMailProfile)}>
      {(Object.entries(MAIL_PROFILE_LABELS) as [DomainMailProfile, string][]).map(([key, label]) => (
        <option key={key} value={key}>
          {label}
        </option>
      ))}
    </select>
  );
}

export function Stat({ label, value }: { label: string; value: string | number }) {
  return (
    <div>
      <div className="stat-tile-value num">{value}</div>
      <div className="stat-tile-label">{label}</div>
    </div>
  );
}

// CheckStatus -> dataviz status role. "error" (couldn't determine) reads as
// more ambiguous than "fail" (confirmed non-compliant), so it maps to the
// mid-severity "serious" role rather than the worst one. "pending" (no
// result yet, e.g. waiting for TLS-RPT reports) is neither.
const STATUS_TO_ROLE: Record<CheckStatus, "good" | "warning" | "serious" | "critical" | "neutral"> = {
  pass: "good",
  warn: "warning",
  error: "serious",
  fail: "critical",
  pending: "neutral",
};

export function StatusBadge({ status }: { status: CheckStatus }) {
  return <span className={`badge badge--${STATUS_TO_ROLE[status]}`}>{status}</span>;
}

/** Estimated failed-message count (volume x fail rate) — used as the
 * default sort/"worst first" ordering anywhere a list of senders is shown
 * (SenderInventory), so the worst combination of "sends a
 * lot" and "mostly fails" surfaces first instead of just the biggest
 * sender regardless of health. */
export function riskScore(row: { volume: number; dmarc_pass_pct: number | null }): number {
  const failRate = row.dmarc_pass_pct === null ? 0 : 1 - row.dmarc_pass_pct / 100;
  return row.volume * failRate;
}

/** Bold + tinted-background treatment for a low DMARC pass-rate value, so
 * it stands out in a scan rather than relying on text color alone. */
export function passRateStyle(pct: number | null): { color: string; fontWeight: number } | undefined {
  if (pct === null) return undefined;
  if (pct < 50) return { color: "var(--critical-text)", fontWeight: 600 };
  if (pct < 80) return { color: "var(--warning-text)", fontWeight: 600 };
  return undefined;
}

/** A service's first letter in a small box, in place of a logo. */
export function ServiceBadge({ label }: { label: string }) {
  const initial = label.trim().charAt(0).toUpperCase() || "?";
  return (
    <span
      style={{
        display: "inline-flex",
        alignItems: "center",
        justifyContent: "center",
        width: "1.35rem",
        height: "1.35rem",
        border: "1px solid var(--border-strong)",
        color: "var(--ink-secondary)",
        fontFamily: "var(--font-mono)",
        fontSize: "0.7rem",
        marginRight: "0.55rem",
        flexShrink: 0,
      }}
    >
      {initial}
    </span>
  );
}
