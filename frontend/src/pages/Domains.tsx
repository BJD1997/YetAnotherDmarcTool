import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Link } from "react-router-dom";
import {
  FileText,
  Users,
  ShieldCheck,
  MoreVertical,
  RefreshCw,
  Archive,
  ArchiveRestore,
  Trash2,
  ChevronDown,
  ChevronRight,
  Settings as SettingsIcon,
} from "lucide-react";
import { ApiError } from "../api/client";
import type { Domain } from "../api/types";
import type { ActionItem, RankedDomain } from "../api/overview";
import { noDataRecommendation } from "../api/overview";
import { useAuth } from "../auth/AuthContext";
import CopyValue from "../components/CopyValue";
import DomainUsageNote from "../components/settings/DomainUsageNote";
import { ReportFreshnessValue } from "../components/overview/widgets";
import { MAIL_PROFILE_LABELS, VerificationBadge } from "../components/domain/shared";
import { useDeleteDomain, useDomains, useRankedDomains, useUpdateDomain, useVerifyDomain } from "../hooks/useDomains";
import { useOverviewActionQueue } from "../hooks/useOverviewResources";

const NEEDS_YOU = new Set(["warning", "serious", "critical"]);

// `children` sit between the heading and the list: the figures over all domains.
export default function Domains({ children }: { children?: ReactNode }) {
  const { user } = useAuth();
  const { data: domains, isLoading } = useDomains();
  const { data: ranked } = useRankedDomains();
  const rankedById = new Map((ranked ?? []).map((r) => [r.domain_id, r]));

  const apexDomains = (domains ?? []).filter((d) => !d.parent_domain_id);
  const subdomainsByParent = new Map<string, Domain[]>();
  for (const d of domains ?? []) {
    if (d.parent_domain_id) {
      const list = subdomainsByParent.get(d.parent_domain_id) ?? [];
      list.push(d);
      subdomainsByParent.set(d.parent_domain_id, list);
    }
  }

  const canManage = user?.role === "org_admin";

  // The queue comes most urgent first, so the first item of a domain is its top one.
  const { data: queue } = useOverviewActionQueue(null);
  const todoById = new Map<string, ActionItem>();
  for (const item of queue ?? []) {
    if (item.domain_id && NEEDS_YOU.has(item.severity) && !todoById.has(item.domain_id)) todoById.set(item.domain_id, item);
  }
  const needsYou = (d: Domain) => todoById.has(d.id) || (subdomainsByParent.get(d.id) ?? []).some((sub) => todoById.has(sub.id));
  const needing = apexDomains.filter(needsYou);
  const [onlyNeeding, setOnlyNeeding] = useState(false);
  const shown = onlyNeeding ? needing : apexDomains;

  return (
    <section>
      <div className="page-header">
        <div>
          <h1>{needing.length > 0 ? `${needing.length} of ${apexDomains.length} domains need you` : "Domains"}</h1>
          <p className="page-subtitle">
            A domain must be verified (proof you control its DNS) before any best-practice checks run against it.
          </p>
          {canManage && <DomainUsageNote style={{ marginTop: "0.3rem" }} />}
        </div>
        {canManage && (
          <Link to="/settings/domains" className="btn btn--secondary btn--sm">
            <SettingsIcon />
            Add domain
          </Link>
        )}
      </div>

      {children}

      {isLoading && <p className="muted">Loading…</p>}
      {!isLoading && apexDomains.length === 0 && (
        <p className="empty-state">
          No domains yet. {canManage && <Link to="/settings/domains">Add one in Settings.</Link>}
        </p>
      )}

      {!isLoading && apexDomains.length > 0 && needing.length > 0 && (
        <div className="detail-tabs" style={{ marginBottom: "0.75rem", borderBottom: 0 }}>
          <button type="button" className={`detail-tab${onlyNeeding ? "" : " active"}`} aria-pressed={!onlyNeeding} onClick={() => setOnlyNeeding(false)}>
            All {apexDomains.length}
          </button>
          <button type="button" className={`detail-tab${onlyNeeding ? " active" : ""}`} aria-pressed={onlyNeeding} onClick={() => setOnlyNeeding(true)}>
            Needs you {needing.length}
          </button>
        </div>
      )}

      {!isLoading && apexDomains.length > 0 && (
        <div className="table-wrap" style={{ marginBottom: "2rem" }}>
          <table className="table">
            <thead>
              <tr>
                <th>Domain</th>
                <th title="Overall: setup (DNS checks, policy strength) and delivery (DMARC pass rate) together — not a raw pass rate itself. Hover a grade for both parts.">
                  Grade
                </th>
                <th>Policy</th>
                <th title="Last 90 days, excluding traffic from senders you've marked blocked — the same population the grade is scored on.">
                  Messages (90d)
                </th>
                <th title="Last 90 days, excluding traffic from senders you've marked blocked — the same population the grade is scored on.">
                  Failed (90d)
                </th>
                <th>Last report</th>
                <th>What to do</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {shown.map((domain) => {
                const subs = subdomainsByParent.get(domain.id) ?? [];
                return (
                  <DomainTreeRows
                    key={domain.id}
                    domain={domain}
                    subdomains={subs}
                    canManage={canManage}
                    ranked={rankedById.get(domain.id)}
                    rankedById={rankedById}
                    todoById={todoById}
                  />
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function DomainTreeRows({
  domain,
  subdomains,
  canManage,
  ranked,
  rankedById,
  todoById,
}: {
  domain: Domain;
  subdomains: Domain[];
  canManage: boolean;
  ranked: RankedDomain | undefined;
  rankedById: Map<string, RankedDomain>;
  todoById: Map<string, ActionItem>;
}) {
  return (
    <>
      <DomainRow domain={domain} canManage={canManage} ranked={ranked} todo={todoById.get(domain.id)} indent={false} />
      {subdomains.map((sub) => (
        <DomainRow key={sub.id} domain={sub} canManage={canManage} ranked={rankedById.get(sub.id)} todo={todoById.get(sub.id)} indent />
      ))}
    </>
  );
}

// The row already names the domain.
function withoutDomain(title: string, name: string): string {
  if (title.startsWith(`${name}: `)) return title.slice(name.length + 2);
  if (title.startsWith(`${name} `)) return title.slice(name.length + 1);
  return title;
}

function gradeRole(grade: string): "good" | "warning" | "critical" {
  if (grade === "A" || grade === "B") return "good";
  if (grade === "C") return "warning";
  return "critical";
}

function DomainRow({
  domain,
  canManage,
  ranked,
  todo,
  indent,
}: {
  domain: Domain;
  canManage: boolean;
  ranked: RankedDomain | undefined;
  todo: ActionItem | undefined;
  indent: boolean;
}) {
  const [showInstructions, setShowInstructions] = useState(false);
  // The menu is rendered on <body> at a fixed position: inside the table's
  // scroll box it got clipped on the last rows.
  const [menuStyle, setMenuStyle] = useState<CSSProperties | null>(null);
  const menuOpen = menuStyle !== null;
  const menuButton = useRef<HTMLButtonElement>(null);

  function setMenuOpen(open: boolean | ((wasOpen: boolean) => boolean)) {
    const next = typeof open === "function" ? open(menuOpen) : open;
    const rect = menuButton.current?.getBoundingClientRect();
    if (!next || !rect) {
      setMenuStyle(null);
      return;
    }
    const right = document.documentElement.clientWidth - rect.right;
    const spaceBelow = window.innerHeight - rect.bottom;
    // Open upwards near the bottom of the window (the menu is ~200px tall);
    // in a very short window it scrolls rather than running off-screen.
    setMenuStyle(
      spaceBelow < 220 && rect.top > spaceBelow
        ? { position: "fixed", right, top: "auto", bottom: window.innerHeight - rect.top + 4, maxHeight: rect.top - 12, overflowY: "auto" }
        : { position: "fixed", right, top: rect.bottom + 4, maxHeight: spaceBelow - 12, overflowY: "auto" },
    );
  }

  // A fixed menu would stay put while the page scrolls, so close it instead.
  useEffect(() => {
    if (!menuOpen) return;
    const close = () => setMenuStyle(null);
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    return () => {
      window.removeEventListener("scroll", close, true);
      window.removeEventListener("resize", close);
    };
  }, [menuOpen]);
  const [actionError, setActionError] = useState<string | null>(null);

  const verifyDomain = useVerifyDomain(domain.id, (result) => {
    if (!result.verified) setShowInstructions(true);
  });

  const deleteDomain = useDeleteDomain(
    domain.id,
    () => {
      setActionError(null);
    },
    (err) => setActionError(err instanceof ApiError ? err.message : "failed to remove domain"),
  );

  const toggleActive = useUpdateDomain(
    domain.id,
    () => {
      setActionError(null);
      setMenuOpen(false);
    },
    (err) => setActionError(err instanceof ApiError ? err.message : "failed to update domain"),
  );

  // An archived, verified domain goes together with its reports, so that
  // asks for its name. Any other has no history of its own to lose.
  const deletesReports = !domain.is_active && domain.verification_status === "verified";
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const [confirmName, setConfirmName] = useState("");

  function handleRemove() {
    setMenuOpen(false);
    if (deletesReports) {
      setConfirmName("");
      setConfirmingDelete(true);
      return;
    }
    if (window.confirm(`Remove ${domain.name}? This can't be undone.`)) {
      deleteDomain.mutate({ withReports: false });
    }
  }

  const isPending = domain.verification_status === "pending" || !!domain.added_without_verification;
  const hasReports = !!ranked && !ranked.not_verified && !ranked.insufficient_data;
  const reportHours = ranked?.last_report_at ? (Date.now() - new Date(ranked.last_report_at).getTime()) / 3_600_000 : null;
  const colSpan = 8;

  return (
    <>
      <tr style={{ opacity: domain.is_active ? 1 : 0.6 }}>
        <td>
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", paddingLeft: indent ? "1.4rem" : 0 }}>
            {indent && <span style={{ color: "var(--ink-muted)" }}>└</span>}
            <Link to={`/domains/${domain.id}`} style={{ whiteSpace: "nowrap" }}>
              <strong>{domain.name}</strong>
            </Link>
            {!domain.is_active && <span className="badge badge--neutral">archived</span>}
            {(domain.verification_status !== "verified" || domain.added_without_verification) && <VerificationBadge domain={domain} />}
            {domain.mail_profile !== "sends_mail" && (
              <span className="badge badge--neutral">{MAIL_PROFILE_LABELS[domain.mail_profile]}</span>
            )}
            {canManage && isPending && (
              <>
                <button className="btn btn--ghost btn--sm" onClick={() => setShowInstructions((v) => !v)}>
                  {showInstructions ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                  How to verify
                </button>
                <button className="btn btn--secondary btn--sm" onClick={() => verifyDomain.mutate()} disabled={verifyDomain.isPending}>
                  <RefreshCw />
                  Check now
                </button>
              </>
            )}
          </div>
        </td>
        <td>
          {ranked?.grade && (
            <span
              className={`badge badge--${gradeRole(ranked.grade)}`}
              title={`Setup ${ranked.setup_grade ?? "–"} · Delivery ${ranked.delivery_grade ?? "–"}`}
            >
              {ranked.grade} · {ranked.score}/100
            </span>
          )}
          {!ranked?.grade && ranked?.setup_grade && (
            <span className="badge badge--neutral" title="Setup grade; the overall grade follows once reports arrive">
              Setup {ranked.setup_grade}
            </span>
          )}
          {!ranked?.grade && !ranked?.setup_grade && <span className="muted">—</span>}
        </td>
        <td>
          {ranked?.current_policy ? <span className="badge badge--neutral">p={ranked.current_policy}</span> : <span className="muted">—</span>}
          {ranked?.ready_to_enforce && (
            <span className="badge badge--good" style={{ marginLeft: "0.3rem" }}>
              ready
            </span>
          )}
        </td>
        {hasReports ? (
          <>
            <td className="num">{ranked!.message_volume.toLocaleString()}</td>
            <td className="num" style={ranked!.failed_volume > 0 ? { color: "var(--critical-text)", fontWeight: 600 } : undefined}>
              {ranked!.failed_volume.toLocaleString()}
            </td>
          </>
        ) : ranked && !ranked.not_verified && ranked.insufficient_data ? (
          <td colSpan={2} className="muted" style={{ fontSize: "0.82rem" }} title={noDataRecommendation(ranked)}>
            No data — {noDataRecommendation(ranked)}
          </td>
        ) : (
          <>
            <td className="muted">—</td>
            <td className="muted">—</td>
          </>
        )}
        <td>
          {reportHours !== null ? (
            <span className="muted">
              <ReportFreshnessValue hours={reportHours} />
            </span>
          ) : (
            <span className="muted">—</span>
          )}
        </td>
        <td>
          {todo ? (
            <Link to={todo.link_path ?? `/domains/${domain.id}/fixes`} style={{ color: "inherit", display: "flex", gap: "0.5rem", alignItems: "baseline", minWidth: "14rem" }}>
              <span className={`dot dot--${todo.severity}`} />
              <span>{withoutDomain(todo.title, domain.name)}</span>
            </Link>
          ) : (
            <span className="muted">—</span>
          )}
        </td>
        <td>
          {/* The domain name (first column) already links to the domain's
              overview page — a separate "View" icon here was a redundant
              link to the same place. At the width the browser review used,
              4-5 individual icon buttons wrapped onto multiple lines and
              made rows very tall; consolidating the secondary actions into
              one menu keeps the row a fixed, compact height at any width,
              per the review's own suggested direction, rather than
              reflowing/hiding icons at specific breakpoints. */}
          <div className="chip-row" style={{ justifyContent: "flex-end" }}>
            <div>
              <button ref={menuButton} className="icon-btn" onClick={() => setMenuOpen((v) => !v)} title="Actions">
                <MoreVertical />
              </button>
              {menuOpen && createPortal(
                <>
                  <div style={{ position: "fixed", inset: 0, zIndex: 19 }} onClick={() => setMenuOpen(false)} />
                  <div className="dropdown-menu" style={menuStyle ?? undefined}>
                    {hasReports && (
                      <Link to={`/domains/${domain.id}/reports`} onClick={() => setMenuOpen(false)}>
                        <FileText size={14} />
                        Reports
                      </Link>
                    )}
                    <Link to={`/domains/${domain.id}/senders`} onClick={() => setMenuOpen(false)}>
                      <Users size={14} />
                      Senders
                    </Link>
                    <Link to={`/domains/${domain.id}/dns`} onClick={() => setMenuOpen(false)}>
                      <ShieldCheck size={14} />
                      DNS checks
                    </Link>
                    {canManage && (
                      <>
                        <button onClick={() => toggleActive.mutate({ is_active: !domain.is_active })} disabled={toggleActive.isPending}>
                          {domain.is_active ? <Archive size={14} /> : <ArchiveRestore size={14} />}
                          {domain.is_active ? "Archive" : "Unarchive"}
                        </button>
                        <button onClick={handleRemove} disabled={deleteDomain.isPending}>
                          <Trash2 size={14} />
                          {deletesReports ? "Delete" : "Remove"}
                        </button>
                      </>
                    )}
                  </div>
                </>,
                document.body,
              )}
            </div>
          </div>
        </td>
      </tr>
      {confirmingDelete && deletesReports && (
        <tr>
          <td colSpan={colSpan} style={{ paddingTop: 0 }}>
            <div className="table-note">
              <div className="alert alert--critical" style={{ marginTop: "0.4rem", marginBottom: "0.6rem" }}>
                This permanently deletes <strong>{domain.name}</strong> with all its reports, sender decisions and DNS
                check history. Type the domain name to confirm.
              </div>
              <p className="muted" style={{ fontSize: "0.8rem", margin: "0 0 0.6rem" }}>
                If its DMARC record still sends reports here, the domain shows up again under Detected domains.
              </p>
              <div className="field-row" style={{ marginBottom: "0.4rem" }}>
                <input
                  className="input"
                  aria-label="Domain name to confirm"
                  value={confirmName}
                  onChange={(e) => setConfirmName(e.target.value)}
                  placeholder={domain.name}
                  style={{ width: "260px" }}
                />
                <button
                  className="btn btn--danger btn--sm"
                  disabled={confirmName.trim() !== domain.name || deleteDomain.isPending}
                  onClick={() => deleteDomain.mutate({ withReports: true })}
                >
                  {deleteDomain.isPending ? "Deleting…" : "Confirm delete"}
                </button>
                <button className="btn btn--ghost btn--sm" onClick={() => setConfirmingDelete(false)}>
                  Cancel
                </button>
              </div>
            </div>
          </td>
        </tr>
      )}
      {actionError && (
        <tr>
          <td colSpan={colSpan} style={{ paddingTop: 0 }}>
            <div className="table-note">
              <div className="alert alert--critical" style={{ marginTop: "0.4rem", marginBottom: 0 }}>
                {actionError}
              </div>
            </div>
          </td>
        </tr>
      )}
      {domain.ownership_recheck_deadline && (
        <tr>
          <td colSpan={colSpan} style={{ paddingTop: 0 }}>
            <div className="table-note">
              <div className="alert alert--warning" style={{ marginTop: "0.4rem", marginBottom: "0.4rem" }}>
                The MX records of {domain.name} changed and its verification record is gone. Add it again before{" "}
                {new Date(domain.ownership_recheck_deadline).toLocaleDateString()}, or the domain goes back to
                unverified.
                <div style={{ display: "grid", gap: "0.3rem", marginTop: "0.4rem" }}>
                  <CopyValue label="Host/name" value={domain.verification_record_name} />
                  <CopyValue label="TXT value" value={domain.verification_token} />
                </div>
                {canManage && (
                  <button
                    className="btn btn--secondary btn--sm"
                    style={{ marginTop: "0.5rem" }}
                    onClick={() => verifyDomain.mutate()}
                    disabled={verifyDomain.isPending}
                  >
                    Check now
                  </button>
                )}
              </div>
            </div>
          </td>
        </tr>
      )}
      {isPending && showInstructions && (
        <tr>
          <td colSpan={colSpan} style={{ paddingTop: 0 }}>
            <div className="table-note">
              <div
                style={{
                  marginTop: "0.4rem",
                  marginBottom: "0.4rem",
                  padding: "0.75rem 0.9rem",
                  background: "var(--plane)",
                  border: "1px solid var(--border)",
                  borderRadius: "var(--radius-sm)",
                  fontFamily: "var(--font-mono)",
                  fontSize: "0.83rem",
                }}
              >
                Add this DNS TXT record, then click "Check now". Keep it afterwards: it's checked again when the
                domain's MX records change.
                <div style={{ display: "grid", gap: "0.3rem", marginTop: "0.4rem" }}>
                  <CopyValue label="Host/name" value={domain.verification_record_name} />
                  <CopyValue label="TXT value" value={domain.verification_token} />
                </div>
                {verifyDomain.isSuccess && !verifyDomain.data.verified && (
                  <p style={{ color: "var(--critical-text)", fontFamily: "var(--font-sans)", marginTop: "0.5rem" }}>
                    Not found yet — DNS changes can take a few minutes to propagate.
                  </p>
                )}
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
