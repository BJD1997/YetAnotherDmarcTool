import { Link, Navigate, useSearchParams } from "react-router-dom";
import { ArrowRight, Download, KeyRound, ShieldCheck, Users } from "lucide-react";
import { api } from "../api/client";
import type { Domain } from "../api/types";
import type { Posture, TrendPoint } from "../api/overview";
import { DATE_RANGE_PRESETS } from "../api/overview";
import { useAuth } from "../auth/AuthContext";
import CommandBar from "../components/overview/CommandBar";
import PostureStrip from "../components/overview/PostureStrip";
import TrendChart from "../components/overview/TrendChart";
import ActionQueue from "../components/overview/ActionQueue";
import DomainsNeedingAttention from "../components/overview/DomainsNeedingAttention";
import SenderInventory from "../components/overview/SenderInventory";
import { MailboxHealthWidget } from "../components/overview/widgets";
import { useDomains } from "../hooks/useDomains";
import { useMailboxConnection } from "../hooks/useMailboxConnection";
import { useOnboardingStatus } from "../hooks/useOnboarding";
import { useCurrentOrganization } from "../hooks/useOrganization";
import { useAdminUpdates } from "../hooks/useAdmin";

// Quoted, and text a spreadsheet would read as a formula gets a leading '.
export function csvCell(value: string | number | null | undefined): string {
  let text = value == null ? "" : String(value);
  if (typeof value === "string" && /^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return typeof value === "string" ? `"${text.replace(/"/g, '""')}"` : text;
}

export default function Overview() {
  const [params, setParams] = useSearchParams();
  const requestedDays = Number(params.get("days") ?? "30");
  const days = (DATE_RANGE_PRESETS as readonly number[]).includes(requestedDays) ? requestedDays : 30;
  const { user } = useAuth();

  const { data: domains } = useDomains();
  // The domain picker and the Senders list only cover verified domains:
  // there's nothing to show for one until it's verified.
  const verifiedDomains = (domains ?? []).filter((d) => d.verification_status === "verified");
  const selectedDomain = verifiedDomains.find((d) => d.id === params.get("domain"));
  const domainId = selectedDomain?.id ?? null;
  const { data: onboarding, isLoading: onboardingLoading } = useOnboardingStatus();
  const { data: org } = useCurrentOrganization();
  // Same population that can reach /admin at all — a plain org user would
  // just get a 401 from this endpoint.
  const canSeeUpdates = !!(org?.is_operator && user?.role === "org_admin");
  const { data: updateStatus } = useAdminUpdates({
    enabled: canSeeUpdates,
    staleTime: 5 * 60 * 1000,
  });

  function setDomain(id: string | null) {
    const next = new URLSearchParams(params);
    if (id) next.set("domain", id);
    else next.delete("domain");
    setParams(next, { replace: true });
  }

  function setDays(next_days: number) {
    const next = new URLSearchParams(params);
    next.set("days", String(next_days));
    setParams(next, { replace: true });
  }

  async function handleExport() {
    const query = new URLSearchParams({ days: String(days) });
    if (domainId) query.set("domain_id", domainId);
    const suffix = query.toString();
    const [trend, posture] = await Promise.all([
      api.get<TrendPoint[]>(`/dmarc/trend?${suffix}`),
      api.get<Posture>(`/dmarc/posture?${suffix}`),
    ]);

    const rows: (string | number | null)[][] = [
      [`# YetAnotherDmarcTool overview export — ${selectedDomain?.name ?? "all domains"}, last ${days} days`],
      ["# compliance_pct", posture.compliance_pct],
      ["# failed_volume", posture.failed_volume],
      ["# new_sender_count", posture.new_sender_count],
      ["# ready_to_enforce_count", posture.ready_to_enforce_count],
      [],
      ["date", "total", "dmarc_pass", "spf_aligned", "dkim_aligned", "rejected"],
      ...trend.map((t) => [t.date, t.total, t.dmarc_pass, t.spf_aligned, t.dkim_aligned, t.rejected]),
    ];
    const lines = rows.map((row) => row.map(csvCell).join(","));

    const blob = new Blob([lines.join("\n")], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `dmarc-overview-${domainId ?? "all"}-${days}d.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  if (onboardingLoading || !onboarding) {
    return <p className="muted" style={{ padding: "2rem" }}>Loading…</p>;
  }

  // Org admins finish the whole wizard (reporting address, Ask AI) even
  // when they left it after verifying a domain; it resumes where they were.
  if (
    !onboarding.has_mailbox ||
    !onboarding.has_verified_domain ||
    (onboarding.user_role === "org_admin" && !onboarding.wizard_completed)
  ) {
    return <Navigate to="/onboarding" replace />;
  }

  if (!onboarding.has_any_report) {
    return <WaitingForReports domains={domains ?? []} />;
  }

  return (
    <section className="overview-page">
      <div className="page-header">
        <div>
          <h1>Overview</h1>
          <p className="page-subtitle">
            Authentication posture, senders, and open issues across your domains, in one place.
          </p>
        </div>
      </div>

      {canSeeUpdates && updateStatus?.update_available && (
        <div className="alert alert--good" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "0.5rem" }}>
          <span style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <Download size={15} />
            Update available: <strong>{updateStatus.latest_version}</strong>
          </span>
          <Link to="/admin/updates" className="btn btn--secondary btn--sm">
            View update
          </Link>
        </div>
      )}

      <CommandBar
        domains={verifiedDomains}
        domainId={domainId}
        onDomainChange={setDomain}
        days={days}
        onDaysChange={setDays}
        onExport={handleExport}
      />

      <PostureStrip domainId={domainId} days={days} />

      <div className="overview-main-grid">
        <TrendChart domainId={domainId} days={days} />
        <div className="overview-side-stack">
          {/* Scrolls inside the same height as the trend card beside it. */}
          <div className="card overview-widget overview-widget--scroll">
            <ActionQueue domainId={domainId} />
            {!domainId && <DomainsNeedingAttention />}
          </div>
        </div>
      </div>

      <SenderInventory domainId={domainId} domains={verifiedDomains} />
    </section>
  );
}

function WaitingForReports({ domains }: { domains: Domain[] }) {
  const { data: connection, isLoading: mailboxLoading } = useMailboxConnection();
  const focusDomain = [...domains.filter((d) => !d.parent_domain_id)].sort((a, b) => b.created_at.localeCompare(a.created_at))[0];

  return (
    <section>
      <div className="page-header">
        <div>
          <h1>Overview</h1>
          <p className="page-subtitle">Setup is done — waiting for your first DMARC aggregate report to arrive.</p>
        </div>
      </div>

      <div className="card">
        <div className="chip-row" style={{ marginBottom: "0.75rem" }}>
          <MailboxHealthWidget connection={connection} isLoading={mailboxLoading} />
        </div>
        <p className="muted" style={{ marginBottom: 0 }}>
          DMARC aggregate reports usually arrive daily — most senders publish their first one within 24–48 hours.
          This page will switch to your real posture, senders, and action queue automatically once reports start
          arriving.
        </p>
      </div>

      <div className="card">
        <div className="stat-tile-label" style={{ marginBottom: "0.6rem" }}>
          While you wait
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem" }}>
          <Link to="/settings/domains" className="chip-row" style={{ textDecoration: "none" }}>
            <ArrowRight size={14} /> Add another domain
          </Link>
          {focusDomain && (
            <Link to={`/domains/${focusDomain.id}`} className="chip-row" style={{ textDecoration: "none" }}>
              <KeyRound size={14} /> Add DKIM selectors
            </Link>
          )}
          <Link to="/team" className="chip-row" style={{ textDecoration: "none" }}>
            <Users size={14} /> Share your sign-in link with your team
          </Link>
          {focusDomain && (
            <Link to={`/domains/${focusDomain.id}`} className="chip-row" style={{ textDecoration: "none" }}>
              <ShieldCheck size={14} /> Review DNS recommendations
            </Link>
          )}
        </div>
      </div>
    </section>
  );
}
