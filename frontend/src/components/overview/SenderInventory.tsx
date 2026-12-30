import { useEffect, useRef, useState, type RefObject } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ChevronDown, ChevronRight, Pencil, Plus } from "lucide-react";
import type { Domain } from "../../api/types";
import type { SenderInventoryRow, SenderReviewStatus, SenderReviewUpdate, SenderSourceIp } from "../../api/overview";
import { useAuth } from "../../auth/AuthContext";
import { useInView } from "../../hooks/useInView";
import { useCurrentOrganization } from "../../hooks/useOrganization";
import { useSenderInventory, useUpdateSenderReview } from "../../hooks/useOverviewResources";
import { ServiceBadge, riskScore, passRateStyle } from "../domain/shared";
import AskAiButton from "../shared/AskAiButton";

interface MergedRow extends SenderInventoryRow {
  domain_id: string;
  domain_name: string;
}

// Blocked senders that only ever sent a handful of messages are usually
// long-tail noise (scanners, one-off misconfigured hosts) — worth keeping
// out of the main scan, not worth deleting the record of.
const BLOCKED_LOW_VOLUME_THRESHOLD = 10;

// Recency window: senders/IPs with no traffic in this window drop out, so a
// decommissioned host (e.g. an old web01 replaced by web02) stops cluttering
// the list without any manual step. Defaults to a recent window; "All time"
// still shows everything.
const WINDOW_OPTIONS: { label: string; days: number | null }[] = [
  { label: "Last 30 days", days: 30 },
  { label: "Last 60 days", days: 60 },
  { label: "Last 90 days", days: 90 },
  { label: "Last 180 days", days: 180 },
  { label: "All time", days: null },
];
// Until the organization (and its rating period) has loaded.
const FALLBACK_WINDOW_DAYS = 90;

type FilterKey = "all" | "failing" | "unknown" | "approved" | "needs_owner" | "spoofed" | "rdns" | "archived";

// The threshold "Failing" filters on — surfaced in its tooltip below since
// the number itself is otherwise invisible in the UI (a sender at 60% pass
// not appearing under "Failing" looks arbitrary without it).
const FAILING_MAX_PASS_PCT = 50;

const FILTERS: { key: FilterKey; label: string; title: string }[] = [
  { key: "all", label: "All", title: "Every sender in this range" },
  { key: "failing", label: "Failing", title: `DMARC pass rate below ${FAILING_MAX_PASS_PCT}%` },
  { key: "unknown", label: "Unknown", title: "Not yet reviewed (status: pending)" },
  { key: "approved", label: "Approved", title: "Reviewed and approved as legitimate" },
  { key: "needs_owner", label: "Needs owner", title: "No owner assigned yet, regardless of review status" },
  {
    key: "spoofed",
    label: "Likely spoofed",
    title: "Mostly rejected/quarantined and essentially unauthenticated, and not yet approved",
  },
  { key: "rdns", label: "rDNS issues", title: "Approved senders without forward-confirmed reverse DNS" },
  { key: "archived", label: "Archived", title: "Reviewed and archived — hidden from every other filter" },
];

function matchesFilter(row: MergedRow, filter: FilterKey): boolean {
  switch (filter) {
    case "all":
      return true;
    case "failing":
      return row.dmarc_pass_pct !== null && row.dmarc_pass_pct < FAILING_MAX_PASS_PCT;
    case "unknown":
      return row.status === "pending";
    case "approved":
      return row.status === "approved";
    case "needs_owner":
      return row.owner === null;
    case "spoofed":
      // Matches the "likely spoofed" badge's own condition (see
      // SenderInventoryRowView below) — a sender a human has already
      // reviewed and approved isn't "likely" anything anymore regardless
      // of the traffic pattern that originally flagged it, so showing it
      // under this filter (while the badge itself stays hidden for it)
      // was a real inconsistency, not just a cosmetic one.
      return row.likely_spoofed && row.status === "pending";
    case "rdns":
      // Only meaningful for senders you've claimed as your own — a spoofer with
      // no reverse DNS is expected, not a problem to fix.
      return row.status === "approved" && row.fcrdns_status !== "pass";
    case "archived":
      return row.status === "archived";
  }
}

export default function SenderInventory({ domainId, domains }: { domainId: string | null; domains: Domain[] }) {
  const { user } = useAuth();
  const canManage = user?.role === "org_admin";
  const [searchParams] = useSearchParams();
  // Action-queue items about a specific sender link straight here with
  // ?highlight={service_label} — that sender must be visible regardless of
  // whatever filter is active, or the link would land the user on a page
  // that looks like it dropped the very thing they clicked through for. The
  // window stays on its default (the same 90 days the Action queue counts);
  // only if the sender isn't in it does it widen to all time (see below).
  const highlightLabel = searchParams.get("highlight");
  const [filter, setFilter] = useState<FilterKey>("all");
  const [showBlockedGroup, setShowBlockedGroup] = useState(false);
  // Defaults to the organization's rating period (Settings → Rating & advice), the
  // same window the Action queue counts in; undefined = not changed here.
  const { data: org } = useCurrentOrganization();
  const [chosenWindowDays, setWindowDays] = useState<number | null | undefined>(undefined);
  const windowDays = chosenWindowDays === undefined ? (org?.rating_window_days ?? FALLBACK_WINDOW_DAYS) : chosenWindowDays;
  const { ref: cardRef, inView } = useInView<HTMLDivElement>();
  const highlightedRowRef = useRef<HTMLTableRowElement | null>(null);

  const targetDomains = domainId ? domains.filter((d) => d.id === domainId) : domains;
  // This is the heaviest query on the Overview page (DNS-bound identify_many
  // on the backend), so it's deferred until the card actually scrolls into
  // view instead of joining the rest of the page's opening request burst.
  // isPending (not isLoading) covers both "still waiting to come into view"
  // and "actively fetching" — isLoading alone is false while the query sits
  // disabled pre-view, which would otherwise show the empty state early.
  const { data, isPending, isPlaceholderData } = useSenderInventory(targetDomains, windowDays, riskScore, inView);
  const updateReview = useUpdateSenderReview();

  const allRows = data ?? [];
  const isLoading = isPending;
  const isHighlighted = (r: SenderInventoryRow) => r.service_label === highlightLabel;
  // Archived senders are hidden everywhere except the explicit "Archived"
  // filter — that's the whole point of archiving one. The highlighted row
  // is exempt from both that and the active chip filter (see above).
  const filteredRows = allRows.filter(
    (r) => isHighlighted(r) || (matchesFilter(r, filter) && (filter === "archived" || r.status !== "archived")),
  );
  const rows = filteredRows.filter((r) => isHighlighted(r) || !(r.status === "blocked" && r.volume < BLOCKED_LOW_VOLUME_THRESHOLD));
  const collapsedBlockedRows = filteredRows.filter(
    (r) => !isHighlighted(r) && r.status === "blocked" && r.volume < BLOCKED_LOW_VOLUME_THRESHOLD,
  );
  // Same "all" vs "archived" distinction filteredRows applies, so a filter's
  // count always matches how many rows clicking it would actually show.
  const filterCounts = Object.fromEntries(
    FILTERS.map((f) => [f.key, allRows.filter((r) => matchesFilter(r, f.key) && (f.key === "archived" || r.status !== "archived")).length]),
  ) as Record<FilterKey, number>;

  // A highlighted sender with no mail in the current window: widen to all
  // time once, so the link still lands on it.
  const widenedForHighlight = useRef(false);
  useEffect(() => {
    if (!highlightLabel || isPending || isPlaceholderData || windowDays === null || widenedForHighlight.current) return;
    if (!allRows.some(isHighlighted)) {
      widenedForHighlight.current = true;
      setWindowDays(null);
    }
  });

  useEffect(() => {
    if (highlightLabel && highlightedRowRef.current) {
      highlightedRowRef.current.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }, [highlightLabel, rows.length]);

  return (
    <div className="card" ref={cardRef}>
      <div className="card-header" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "0.5rem" }}>
        <h3>
          Sender inventory
          {isPlaceholderData && (
            <span className="muted" style={{ fontSize: "0.8rem", fontWeight: 400, marginLeft: "0.5rem" }}>
              Updating…
            </span>
          )}
        </h3>
        <select
          className="input"
          style={{ padding: "0.25rem 0.5rem", fontSize: "0.8rem", width: "auto" }}
          value={windowDays ?? "all"}
          onChange={(e) => setWindowDays(e.target.value === "all" ? null : Number(e.target.value))}
          title="Senders with no traffic in this window drop off — retired hosts stop cluttering the list."
        >
          {WINDOW_OPTIONS.map((o) => (
            <option key={o.label} value={o.days ?? "all"}>
              {o.label}
            </option>
          ))}
        </select>
      </div>
      {!isLoading && allRows.length > 0 && (
        <div className="chip-row" style={{ marginBottom: "0.4rem" }}>
          {FILTERS.map((f) => (
            <button
              key={f.key}
              className="btn btn--ghost btn--sm"
              title={f.title}
              style={
                filter === f.key
                  ? { background: "var(--accent-wash)", color: "var(--accent)" }
                  : undefined
              }
              onClick={() => setFilter(f.key)}
            >
              {f.label} ({filterCounts[f.key]})
            </button>
          ))}
        </div>
      )}
      {!isLoading && allRows.length > 0 && (
        <p className="muted" style={{ fontSize: "0.8rem", marginBottom: "0.6rem" }}>
          Showing {rows.length + collapsedBlockedRows.length} of {allRows.length} senders
        </p>
      )}
      {isLoading && <p className="muted">Loading…</p>}
      {!isLoading && allRows.length === 0 && <p className="empty-state">No senders observed in this range.</p>}
      {!isLoading && allRows.length > 0 && filteredRows.length === 0 && (
        <p className="empty-state">No senders match this filter.</p>
      )}
      {!isLoading && filteredRows.length > 0 && (
        <div className="table-wrap" style={isPlaceholderData ? { opacity: 0.55, transition: "opacity 0.15s" } : undefined}>
          <table className="table">
            <thead>
              <tr>
                <th>Service</th>
                {!domainId && <th>Domain</th>}
                <th>Volume</th>
                <th>DMARC pass</th>
                <th>Status</th>
                <th>Owner</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <SenderInventoryRowView
                  key={`${r.domain_id}:${r.service_label}`}
                  row={r}
                  showDomain={!domainId}
                  canManage={canManage}
                  period={windowDays ?? "all"}
                  highlighted={isHighlighted(r)}
                  rowRef={isHighlighted(r) ? highlightedRowRef : undefined}
                  onUpdate={(body) => updateReview.mutate({ domain_id: r.domain_id, service_label: r.service_label, body })}
                />
              ))}
              {collapsedBlockedRows.length > 0 && (
                // A row above the hidden ones, not a button under the table:
                // that one moved down every time the rows opened.
                <tr>
                  <td colSpan={5 + (domainId ? 0 : 1)} style={{ padding: "0.35rem 0" }}>
                    <button className="btn btn--ghost btn--sm" onClick={() => setShowBlockedGroup((v) => !v)}>
                      {showBlockedGroup ? <ChevronDown /> : <ChevronRight />}
                      {showBlockedGroup ? "Hide" : "Show"} blocked low-volume sources ({collapsedBlockedRows.length})
                    </button>
                  </td>
                </tr>
              )}
              {collapsedBlockedRows.length > 0 && showBlockedGroup &&
                collapsedBlockedRows.map((r) => (
                  <SenderInventoryRowView
                    key={`${r.domain_id}:${r.service_label}`}
                    row={r}
                    showDomain={!domainId}
                    canManage={canManage}
                    period={windowDays ?? "all"}
                    onUpdate={(body) => updateReview.mutate({ domain_id: r.domain_id, service_label: r.service_label, body })}
                  />
                ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

const STATUS_ROLE: Record<SenderReviewStatus, "good" | "warning" | "serious" | "critical" | "neutral"> = {
  pending: "warning",
  approved: "good",
  ignored: "neutral",
  blocked: "critical",
  archived: "neutral",
};

// Per-IP reverse-DNS detail shown in the expanded sender view: the PTR
// hostname, plus whether it forward-confirms back to the IP (FCrDNS).
function FcrdnsCell({ ip }: { ip: SenderSourceIp }) {
  if (ip.fcrdns_valid === null) {
    return (
      <span className="muted" title="This IP has no PTR (reverse DNS) record at all.">
        no PTR
      </span>
    );
  }
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem", fontSize: "0.8rem" }}>
      <span style={{ fontFamily: "var(--font-mono, ui-monospace, monospace)", wordBreak: "break-all" }}>{ip.ptr_hostname}</span>
      {ip.fcrdns_valid === false && (
        <span
          className="badge badge--warning"
          title="This PTR hostname does not resolve back to this IP — reverse DNS is not forward-confirmed (FCrDNS)."
        >
          not confirmed
        </span>
      )}
    </span>
  );
}

// Per-address-family reverse-DNS status shown on an approved sender's row, so a
// clean IPv4 vs a broken IPv6 (the case Gmail/Microsoft actually junk) reads at
// a glance without expanding.
function FamilyRdnsBadge({ family, status }: { family: "IPv4" | "IPv6"; status: "pass" | "partial" | "fail" }) {
  const role = status === "pass" ? "good" : status === "fail" ? "serious" : "warning";
  const glyph = status === "pass" ? "✓" : status === "fail" ? "✗" : "⚠";
  const title =
    status === "pass"
      ? `Every ${family} sending IP has forward-confirmed reverse DNS.`
      : status === "fail"
        ? `No ${family} sending IP has forward-confirmed reverse DNS (PTR pointing back to the IP)${family === "IPv6" ? " — Gmail/Microsoft commonly junk or reject IPv6 mail without it." : "."}`
        : `Some ${family} sending IPs lack forward-confirmed reverse DNS.`;
  return (
    <span className={`badge badge--${role}`} style={{ marginLeft: "0.4rem" }} title={title}>
      {family} {glyph}
    </span>
  );
}

function SenderInventoryRowView({
  row,
  showDomain,
  canManage,
  period,
  onUpdate,
  highlighted = false,
  rowRef,
}: {
  row: MergedRow;
  showDomain: boolean;
  canManage: boolean;
  // The list's chosen period, so Ask AI looks at the same data.
  period: number | "all";
  onUpdate: (body: Partial<Pick<SenderReviewUpdate, "status" | "owner">>) => void;
  highlighted?: boolean;
  rowRef?: RefObject<HTMLTableRowElement | null>;
}) {
  const [expanded, setExpanded] = useState(highlighted);
  const [editingStatus, setEditingStatus] = useState(false);
  const [editingOwner, setEditingOwner] = useState(false);
  const [ownerDraft, setOwnerDraft] = useState(row.owner ?? "");
  // Every sender expands to its per-IP detail, one IP or many, so rows
  // behave the same.
  const canExpand = row.source_ips.length > 0;
  const colSpan = 5 + (showDomain ? 1 : 0);

  return (
    <>
      <tr ref={rowRef} style={highlighted ? { background: "var(--accent-wash)" } : undefined}>
        <td>
          <div style={{ display: "flex", alignItems: "center" }}>
            {canExpand ? (
              <button
                className="icon-btn"
                style={{ width: 20, height: 20, marginRight: "0.15rem" }}
                onClick={() => setExpanded((v) => !v)}
                aria-label={expanded ? "Collapse" : "Expand"}
              >
                {expanded ? <ChevronDown style={{ width: 14, height: 14 }} /> : <ChevronRight style={{ width: 14, height: 14 }} />}
              </button>
            ) : (
              <span style={{ width: 20, display: "inline-block", flexShrink: 0 }} />
            )}
            <ServiceBadge label={row.service_label} />
            {row.service_label}
            {row.source_ip_count > 1 && (
              <span className="muted" style={{ fontSize: "0.8rem" }}>
                {" "}
                ({row.source_ip_count} IPs)
              </span>
            )}
            {/* Blocked senders should keep failing: nothing to ask. */}
            {row.dmarc_pass_pct !== null && row.dmarc_pass_pct < 90 && row.status !== "blocked" && (
              <span style={{ marginLeft: "0.4rem" }}>
                <AskAiButton
                  domainId={row.domain_id}
                  hint={{ kind: "sender", subject: row.service_label, period }}
                  issue={`Sender "${row.service_label}" passes DMARC on only ${row.dmarc_pass_pct}% of its mail.`}
                />
              </span>
            )}
            {row.likely_spoofed && row.status === "pending" && (
              <span className="badge badge--critical" style={{ marginLeft: "0.4rem" }}>
                likely spoofed
              </span>
            )}
            {row.status === "approved" && row.fcrdns_status !== "pass" && (
              <>
                {row.fcrdns_status_v4 !== null && <FamilyRdnsBadge family="IPv4" status={row.fcrdns_status_v4} />}
                {row.fcrdns_status_v6 !== null && <FamilyRdnsBadge family="IPv6" status={row.fcrdns_status_v6} />}
              </>
            )}
            {row.sends_ipv6 && !(row.status === "approved" && row.fcrdns_status !== "pass") && (
              <span
                className="badge badge--neutral"
                style={{ marginLeft: "0.4rem" }}
                title="This sender uses IPv6. IPv6 senders face stricter deliverability rules (a valid PTR and, for Gmail/Microsoft, DKIM are effectively required)."
              >
                IPv6
              </span>
            )}
          </div>
        </td>
        {showDomain && (
          <td>
            <Link to={`/domains/${row.domain_id}`}>{row.domain_name}</Link>
          </td>
        )}
        <td className="num">{row.volume.toLocaleString()}</td>
        <td className="num">
          <span style={passRateStyle(row.dmarc_pass_pct)}>{row.dmarc_pass_pct === null ? "—" : `${row.dmarc_pass_pct}%`}</span>
        </td>
        <td>
          {canManage && editingStatus ? (
            <select
              className="input"
              autoFocus
              style={{ padding: "0.2rem 0.4rem", fontSize: "0.78rem" }}
              value={row.status}
              onChange={(e) => {
                onUpdate({ status: e.target.value as SenderReviewStatus });
                setEditingStatus(false);
              }}
              onBlur={() => setEditingStatus(false)}
            >
              <option value="pending">pending</option>
              <option value="approved">approved</option>
              <option value="ignored">ignored</option>
              <option value="blocked">blocked</option>
              <option value="archived">archived</option>
            </select>
          ) : (
            <span style={{ display: "inline-flex", alignItems: "center", gap: "0.3rem" }}>
              <span className={`badge badge--${STATUS_ROLE[row.status]}`}>{row.status}</span>
              {canManage && (
                <button
                  className="icon-btn"
                  style={{ width: 20, height: 20 }}
                  onClick={() => setEditingStatus(true)}
                  aria-label="Change status"
                >
                  <Pencil style={{ width: 12, height: 12 }} />
                </button>
              )}
            </span>
          )}
        </td>
        <td>
          {canManage && editingOwner ? (
            <input
              className="input"
              style={{ padding: "0.2rem 0.4rem", fontSize: "0.78rem", width: "120px" }}
              value={ownerDraft}
              autoFocus
              onChange={(e) => setOwnerDraft(e.target.value)}
              onBlur={() => {
                setEditingOwner(false);
                if (ownerDraft !== (row.owner ?? "")) onUpdate({ owner: ownerDraft || null });
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter") e.currentTarget.blur();
              }}
            />
          ) : row.owner ? (
            <span
              className="badge badge--neutral"
              style={{ cursor: canManage ? "pointer" : undefined, textTransform: "none" }}
              onClick={() => canManage && setEditingOwner(true)}
            >
              {row.owner}
            </span>
          ) : canManage ? (
            <button className="icon-btn" style={{ width: 22, height: 22 }} onClick={() => setEditingOwner(true)} aria-label="Set owner">
              <Plus style={{ width: 14, height: 14 }} />
            </button>
          ) : (
            <span className="muted">—</span>
          )}
        </td>
      </tr>
      {expanded && (
        <tr>
          <td colSpan={colSpan} style={{ padding: "0 0 0.75rem 2.1rem", borderBottom: "1px solid var(--border)" }}>
            <table className="table" style={{ width: "100%" }}>
              <thead>
                <tr>
                  <th>Source IP</th>
                  <th>Reverse DNS</th>
                  <th>Volume</th>
                  <th>SPF aligned</th>
                  <th>DKIM aligned</th>
                  <th>Accepted</th>
                  <th>Quarantined</th>
                  <th>Rejected</th>
                </tr>
              </thead>
              <tbody>
                {row.source_ips.map((ip) => (
                  <tr key={ip.source_ip}>
                    <td>
                      <a href={`https://ipinfo.io/${ip.source_ip}`} target="_blank" rel="noreferrer">
                        {ip.source_ip}
                      </a>
                      {ip.is_ipv6 && (
                        <span className="badge badge--neutral" style={{ marginLeft: "0.35rem" }} title="IPv6 source">
                          v6
                        </span>
                      )}
                    </td>
                    <td>
                      <FcrdnsCell ip={ip} />
                    </td>
                    <td className="num">{ip.volume.toLocaleString()}</td>
                    <td className="num">{ip.spf_aligned_pct === null ? "—" : `${ip.spf_aligned_pct}%`}</td>
                    <td className="num">{ip.dkim_aligned_pct === null ? "—" : `${ip.dkim_aligned_pct}%`}</td>
                    <td className="num">{ip.accepted}</td>
                    <td className="num" style={{ color: ip.quarantined > 0 ? "var(--warning-text)" : undefined }}>
                      {ip.quarantined}
                    </td>
                    <td className="num" style={{ color: ip.rejected > 0 ? "var(--critical-text)" : undefined }}>
                      {ip.rejected}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </td>
        </tr>
      )}
    </>
  );
}
