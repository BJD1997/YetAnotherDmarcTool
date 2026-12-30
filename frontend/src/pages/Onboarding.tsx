import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ArrowLeft, ArrowRight, Check, RefreshCw, CheckCircle2, Globe, KeyRound, ShieldCheck, Users } from "lucide-react";
import { ApiError } from "../api/client";
import type { Domain, Organization } from "../api/types";
import type { OnboardingStatus } from "../api/onboarding";
import MailboxConnectionSection from "../components/settings/MailboxConnectionSection";
import AddDomainForm from "../components/settings/AddDomainForm";
import CopyValue from "../components/CopyValue";
import PolicyBuilder from "../components/policy-builder/PolicyBuilder";
import { MailboxHealthWidget } from "../components/overview/widgets";
import { DkimSelectors } from "./domain-detail/DnsChecksTab";
import { useDeleteDomain, useDomains, useVerifyDomain } from "../hooks/useDomains";
import { useMailboxConnection } from "../hooks/useMailboxConnection";
import { queryKeys } from "../hooks/queryKeys";
import { useCompleteOnboarding, useGenerateHostedReportAddress, useOnboardingStatus } from "../hooks/useOnboarding";
import { useCurrentOrganization } from "../hooks/useOrganization";
import { useRecheckDns } from "../hooks/useDnsChecks";
import { useRuaCheck } from "../hooks/useDomainInsights";
import { ASK_AI_EXPLANATION, AskAiToggle } from "../components/settings/AskAiToggle";
import { useAuth } from "../auth/AuthContext";
import { CHECK_LABELS, type CheckResult } from "../api/dnsChecks";

// Read by screen readers, not shown: the check icon says "done" visually.
const VISUALLY_HIDDEN = {
  position: "absolute",
  width: 1,
  height: 1,
  overflow: "hidden",
  clip: "rect(0 0 0 0)",
  whiteSpace: "nowrap",
} as const;

const STEP_LABELS = ["Domain", "Reports", "DMARC record", "DNS check", "Done"];

// Resumes at the first unfinished step, judged only by what's actually set
// up, so whoever opens the wizard lands in the right place.
export function deriveStep(status: OnboardingStatus): number {
  if (!status.has_verified_domain) return 1;
  if (!status.has_mailbox) return 2;
  if (!status.has_dns_baseline) return 3;
  return 4;
}

export default function Onboarding() {
  const { data: status } = useOnboardingStatus();
  const { data: org } = useCurrentOrganization();
  const { data: domains } = useDomains({
    // Shows a background verification without the user doing anything.
    refetchInterval: (query) => {
      const apex = (query.state.data ?? []).filter((d) => !d.parent_domain_id);
      return apex.some((d) => d.verification_status === "pending") ? 10000 : false;
    },
  });

  const [step, setStep] = useState<number | null>(null);

  // Seeded once from what is set up; after that Back and Continue decide.
  useEffect(() => {
    if (status && step === null) setStep(deriveStep(status));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status !== undefined]);

  const apexDomains = (domains ?? []).filter((d) => !d.parent_domain_id);
  // Newest verified domain first: the later steps need a verified one.
  const byNewest = [...apexDomains].sort((a, b) => b.created_at.localeCompare(a.created_at));
  const focusDomain = byNewest.find((d) => d.verification_status === "verified") ?? byNewest[0];

  // During first setup the menu has room for the steps; on a phone, and when
  // the wizard is opened again later, they are a line above it.
  const [menuSlot, setMenuSlot] = useState<HTMLElement | null>(null);
  useEffect(() => setMenuSlot(document.getElementById("setup-steps")), [status?.wizard_completed]);

  if (!status || step === null) {
    return <p className="muted" style={{ padding: "2rem" }}>Loading…</p>;
  }

  const steps = (testIds: boolean) =>
    STEP_LABELS.map((label, i) => {
      const n = i + 1;
      const done = n < step;
      return (
        <span
          key={label}
          data-testid={testIds ? `step-chip-${n}` : undefined}
          className={`step${n === step ? " step--current" : ""}`}
          aria-current={n === step ? "step" : undefined}
        >
          <span className="step-number">{done ? <Check size={12} aria-hidden="true" /> : `0${n}`}</span>
          {label}
          {done && <span style={VISUALLY_HIDDEN}> (done)</span>}
        </span>
      );
    });

  return (
    <section>
      <div className="page-header">
        <div>
          <h1>Set up {status.org_name ?? "your organization"}</h1>
          <p className="page-subtitle">
            Add a domain, choose where its reports go, publish one DNS record and check the rest. A few minutes, most of
            it waiting on DNS.
          </p>
        </div>
      </div>

      {menuSlot && createPortal(<div className="steps steps--menu">{steps(false)}</div>, menuSlot)}
      <div className={menuSlot ? "steps steps--phone" : "steps"}>{steps(true)}</div>

      <div className="card">
        {step === 1 && <DomainStep domain={focusDomain} onNext={() => setStep(2)} />}
        {step === 2 && <ReportsStep domain={focusDomain} onBack={() => setStep(1)} onNext={() => setStep(3)} />}
        {step === 3 && <RecordStep domain={focusDomain} onBack={() => setStep(2)} onNext={() => setStep(4)} />}
        {step === 4 && <DnsCheckStep domain={focusDomain} onBack={() => setStep(3)} onVerify={() => setStep(1)} onNext={() => setStep(5)} />}
        {step === 5 && <DoneStep domain={focusDomain} org={org} onBack={() => setStep(4)} />}
      </div>
    </section>
  );
}

function StepNav({ onBack, onNext, nextLabel = "Continue" }: { onBack?: () => void; onNext?: () => void; nextLabel?: string }) {
  return (
    <div className="chip-row" style={{ marginTop: "1.25rem" }}>
      {onBack && (
        <button className="btn btn--ghost btn--sm" onClick={onBack}>
          <ArrowLeft />
          Back
        </button>
      )}
      {onNext && (
        <button className="btn btn--primary btn--sm" onClick={onNext}>
          {nextLabel}
          <ArrowRight />
        </button>
      )}
    </div>
  );
}

/** True when this server has no hosted mailbox and the organization has no
 *  report mailbox of its own either, so reports have nowhere to arrive. */
function useNoReportMailbox(): boolean {
  const { data: status } = useOnboardingStatus();
  return !!status && !status.has_mailbox;
}

// Adds the first domain, then shows its ownership record until DNS has it.
function DomainStep({ domain, onNext }: { domain: Domain | undefined; onNext: () => void }) {
  const verifyDomain = useVerifyDomain(domain?.id ?? "");
  const [removeError, setRemoveError] = useState<string | null>(null);
  const remove = useDeleteDomain(domain?.id ?? "", undefined, (err) =>
    setRemoveError(err instanceof ApiError ? err.message : "couldn't remove the domain"),
  );

  if (!domain) {
    return (
      <div>
        <h2 style={{ marginTop: 0 }}>Add your first domain</h2>
        <p className="section-hint">Start with the domain you send the most mail from. You can add more later.</p>
        <AddDomainForm />
      </div>
    );
  }

  const verified = domain.verification_status === "verified";

  return (
    <div>
      <h2 style={{ marginTop: 0 }}>Verify you own {domain.name}</h2>
      <p className="section-hint">Add this TXT record at your DNS provider. Checks start once it is found.</p>

      {verified ? (
        <div className="alert alert--good">
          <CheckCircle2 size={15} style={{ verticalAlign: "-2px", marginRight: "0.4rem" }} />
          {domain.name} is verified.
        </div>
      ) : (
        <div
          style={{
            padding: "0.75rem 0.9rem",
            background: "var(--plane)",
            border: "1px solid var(--border)",
            borderRadius: "var(--radius-sm)",
            fontSize: "0.83rem",
            display: "grid",
            gap: "0.35rem",
          }}
        >
          <CopyValue label="Host/name" value={domain.verification_record_name} />
          <span>
            <span className="muted">Type</span> <code>TXT</code>
          </span>
          <CopyValue label="Value" value={domain.verification_token} />
          {verifyDomain.isSuccess && !verifyDomain.data.verified && (
            <p style={{ color: "var(--critical-text)", marginTop: "0.2rem", marginBottom: 0 }}>
              Not found yet. DNS changes can take a few minutes.
            </p>
          )}
          <p className="muted" style={{ marginTop: "0.2rem", marginBottom: 0 }}>
            It is looked up again every few minutes, so you don't have to wait here.
          </p>
        </div>
      )}

      {!verified && (
        <div className="chip-row" style={{ marginTop: "0.75rem" }}>
          <button className="btn btn--secondary btn--sm" onClick={() => verifyDomain.mutate()} disabled={verifyDomain.isPending}>
            <RefreshCw />
            {verifyDomain.isPending ? "Checking…" : "Check now"}
          </button>
          <button
            className="btn btn--ghost btn--sm"
            disabled={remove.isPending}
            onClick={() => { setRemoveError(null); remove.mutate({ withReports: false }); }}
          >
            Use another domain
          </button>
        </div>
      )}
      {removeError && <div className="alert alert--critical">{removeError}</div>}

      <StepNav onNext={verified ? onNext : undefined} />
    </div>
  );
}

// Nothing is created until the admin picks: a hosted address, their own
// mailbox, or no reports for now.
function ReportsStep({ domain, onBack, onNext }: { domain: Domain | undefined; onBack: () => void; onNext: () => void }) {
  // Same query MailboxConnectionSection uses below: one shared fetch.
  const { data: connection } = useMailboxConnection();
  const { data: status } = useOnboardingStatus();
  const queryClient = useQueryClient();
  const [showOwn, setShowOwn] = useState(false);
  const [created, setCreated] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const hosted = created ?? domain?.hosted_report_address ?? null;
  const generate = useGenerateHostedReportAddress(
    domain?.id ?? "",
    (address) => {
      setCreated(address);
      setError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.domains.all });
      void queryClient.invalidateQueries({ queryKey: queryKeys.onboarding.status });
    },
    (err) => setError(err instanceof ApiError ? err.message : "couldn't create a hosted address"),
  );
  const hostedOffered = !!status?.hosted_mailbox_ready;
  const done = !!connection || !!hosted || !!status?.has_mailbox;

  return (
    <div>
      <h2 style={{ marginTop: 0 }}>Where reports arrive</h2>
      <p className="section-hint">
        Mail providers email a daily report about mail sent as {domain?.name ?? "your domain"}. Those reports show who
        sends as you and what would be blocked.
        {hostedOffered ? " Use an address hosted here, a mailbox of your own, or both." : " Read them from a mailbox of your own."}
      </p>
      <div className="chip-row">
        {hostedOffered && !hosted && domain && (
          <button className="btn btn--primary btn--sm" onClick={() => generate.mutate()} disabled={generate.isPending}>
            Use a hosted address
          </button>
        )}
        {!connection && !showOwn && (
          <button className="btn btn--secondary btn--sm" onClick={() => setShowOwn(true)}>
            Use my own mailbox
          </button>
        )}
      </div>
      {showOwn && !connection && (
        <p className="muted" style={{ fontSize: "0.85rem" }}>
          A Microsoft 365 or Google Workspace mailbox has to be on a domain you verified here. Is it on another domain of
          yours? Finish with Skip, add and verify that domain under Domains (as Receive-only), then connect the mailbox
          under Settings.
        </p>
      )}
      {(connection || showOwn) && <MailboxConnectionSection canManage={true} />}
      {hosted && (
        <div className="alert alert--good" style={{ marginTop: "0.75rem" }}>
          Hosted address for {domain?.name}: <CopyValue value={hosted} />
        </div>
      )}
      {error && <div className="alert alert--critical">{error}</div>}
      {done ? (
        <StepNav onBack={onBack} onNext={onNext} />
      ) : (
        <>
          <p className="muted" style={{ fontSize: "0.85rem", marginTop: "1rem", marginBottom: 0 }}>
            No mailbox at hand? DNS checks work without reports. Add a report address later under Settings.
          </p>
          <div className="chip-row" style={{ marginTop: "0.75rem" }}>
            <button className="btn btn--ghost btn--sm" onClick={onBack}>
              <ArrowLeft />
              Back
            </button>
            <button className="btn btn--secondary btn--sm" onClick={onNext}>
              Skip, only DNS checks for now
              <ArrowRight />
            </button>
          </div>
        </>
      )}
    </div>
  );
}

// One record to publish: the DMARC record with the report address in it.
function RecordStep({ domain, onBack, onNext }: { domain: Domain | undefined; onBack: () => void; onNext: () => void }) {
  const [showBuilder, setShowBuilder] = useState(false);
  const { data, isFetching, refetch } = useRuaCheck(domain?.id);
  const noReportMailbox = useNoReportMailbox();

  if (!domain) {
    return <p className="muted">No verified domain yet. Go back and verify one first.</p>;
  }

  if (noReportMailbox) {
    return (
      <div>
        <h2 style={{ marginTop: 0 }}>Your DMARC record</h2>
        <p className="section-hint">
          You chose no report address, so there is nothing to add to the DMARC record of {domain.name} now. The next
          step checks the record as it is.
        </p>
        <StepNav onBack={onBack} onNext={onNext} />
      </div>
    );
  }

  const correct = data?.status === "correct";

  return (
    <div>
      <h2 style={{ marginTop: 0 }}>Your DMARC record</h2>
      <p className="section-hint">
        Reports only arrive when the DMARC record of {domain.name} names your report address in <code>rua=</code>. Build
        the record here and publish it as one TXT record at <code>_dmarc.{domain.name}</code>.
      </p>

      {data && (
        <div className={`alert ${correct ? "alert--good" : "alert--warning"}`}>
          {correct
            ? "The record in DNS already sends reports to your report address."
            : "The record in DNS doesn't send reports to your report address yet."}
        </div>
      )}
      <div className="chip-row">
        <button className={`btn ${correct ? "btn--secondary" : "btn--primary"} btn--sm`} onClick={() => setShowBuilder(true)}>
          Build DMARC record
        </button>
        <button className="btn btn--secondary btn--sm" onClick={() => void refetch()} disabled={isFetching}>
          <RefreshCw />
          {isFetching ? "Checking…" : "Check again"}
        </button>
      </div>
      {!correct && (
        <p className="muted" style={{ fontSize: "0.85rem", marginBottom: 0 }}>
          You can continue while DNS catches up. The overview tells you when the first report is in.
        </p>
      )}

      {showBuilder && (
        <PolicyBuilder domainId={domain.id} domainName={domain.name} onClose={() => { setShowBuilder(false); void refetch(); }} />
      )}

      <StepNav onBack={onBack} onNext={onNext} />
    </div>
  );
}

function DnsCheckStep({
  domain,
  onBack,
  onVerify,
  onNext,
}: {
  domain: Domain | undefined;
  onBack: () => void;
  onVerify: () => void;
  onNext: () => void;
}) {
  const [ranOnce, setRanOnce] = useState(false);
  const recheck = useRecheckDns(domain?.id ?? "", () => setRanOnce(true));

  if (!domain) {
    return <p className="muted">No verified domain yet. Go back and verify one first.</p>;
  }

  if (domain.verification_status === "pending") {
    return (
      <div>
        <h2 style={{ marginTop: 0 }}>Check the DNS of {domain.name}</h2>
        <div className="alert alert--warning">
          {domain.name} isn't verified yet, and the check needs that first. Go{" "}
          <button className="btn btn--ghost btn--sm" onClick={onVerify} style={{ display: "inline-flex", verticalAlign: "-2px" }}>
            back to Domain
          </button>{" "}
          to check now, or continue and come back later.
        </div>
        <StepNav onBack={onBack} onNext={onNext} nextLabel="Skip for now" />
      </div>
    );
  }

  const results = recheck.data ?? [];
  const counts = results.reduce(
    (acc, r) => ({ ...acc, [r.status]: (acc[r.status as keyof typeof acc] ?? 0) + 1 }),
    { pass: 0, warn: 0, fail: 0, error: 0 },
  );

  return (
    <div>
      <h2 style={{ marginTop: 0 }}>Check the DNS of {domain.name}</h2>
      <p className="section-hint">
        Looks at SPF, DKIM, DMARC and how the domain receives mail. Warnings don't block setup.
      </p>

      <DkimSelectors domainId={domain.id} canManage={true} />

      <div style={{ marginTop: "0.9rem" }}>
        <button className={`btn ${ranOnce ? "btn--secondary" : "btn--primary"} btn--sm`} onClick={() => recheck.mutate()} disabled={recheck.isPending}>
          <RefreshCw />
          {recheck.isPending ? "Checking…" : ranOnce ? "Check again" : "Run the check"}
        </button>
      </div>

      {ranOnce && (
        <>
          <div className="alert alert--good" style={{ marginTop: "0.75rem" }}>
            {counts.pass} passing, {counts.warn} {counts.warn === 1 ? "warning" : "warnings"}, {counts.fail} failing, {counts.error} couldn't be checked. The
            domain's DNS checks page explains each result and how to fix it.
          </div>
          <BaselineResults results={results} />
        </>
      )}
      {recheck.isError && (
        <div className="alert alert--warning">
          {recheck.error instanceof ApiError ? recheck.error.message : "Couldn't run the check. Try again."}
        </div>
      )}

      <StepNav onBack={onBack} onNext={ranOnce ? onNext : undefined} />
    </div>
  );
}

// The results right here in the step, rather than a link to the domain
// page: leaving the wizard halfway used to skip its remaining steps.
const RESULT_ORDER: Record<string, number> = { fail: 0, error: 1, warn: 2, pass: 3 };
const RESULT_BADGE: Record<string, { className: string; label: string }> = {
  fail: { className: "badge--critical", label: "failing" },
  error: { className: "badge--neutral", label: "couldn't check" },
  warn: { className: "badge--warning", label: "warning" },
  pass: { className: "badge--good", label: "passing" },
};

function BaselineResults({ results }: { results: CheckResult[] }) {
  const sorted = [...results].sort((a, b) => (RESULT_ORDER[a.status] ?? 9) - (RESULT_ORDER[b.status] ?? 9));
  return (
    <ul style={{ listStyle: "none", padding: 0, margin: "0.75rem 0 0", display: "grid", gap: "0.45rem" }}>
      {sorted.map((r) => {
        const badge = RESULT_BADGE[r.status] ?? { className: "badge--neutral", label: r.status };
        return (
          <li key={r.id} style={{ display: "flex", gap: "0.6rem", alignItems: "baseline", flexWrap: "wrap" }}>
            <span className={`badge ${badge.className}`} style={{ minWidth: "6.5rem", justifyContent: "center" }}>
              {badge.label}
            </span>
            <strong style={{ fontSize: "0.9rem" }}>
              {CHECK_LABELS[r.check_type] ?? r.check_type}
              {r.subject ? ` (${r.subject})` : ""}
            </strong>
            <span className="muted" style={{ fontSize: "0.88rem", minWidth: 0, flex: "1 1 18rem" }}>
              {r.summary}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

function DoneStep({ domain, org, onBack }: { domain: Domain | undefined; org: Organization | undefined; onBack: () => void }) {
  const { user } = useAuth();
  const { data: connection, isLoading: mailboxLoading } = useMailboxConnection();
  const noReportMailbox = useNoReportMailbox();
  const { data: status } = useOnboardingStatus();
  const complete = useCompleteOnboarding();

  // Reaching this last step finishes the wizard: the other pages open up.
  useEffect(() => {
    if (status?.user_role === "org_admin" && !status.wizard_completed && complete.isIdle) complete.mutate();
  }, [status, complete]);

  return (
    <div>
      <h2 style={{ marginTop: 0 }}>Setup is done</h2>
      {noReportMailbox ? (
        <div className="alert alert--warning">
          <strong>No report address yet.</strong> DNS checks run, but senders and pass rates stay empty until reports
          arrive. Add a mailbox under <Link to="/settings">Settings</Link>.
        </div>
      ) : (
        <>
          <p className="section-hint">
            Reports come once a day. The first ones usually arrive 24 to 48 hours after your DMARC record names the
            report address, and the overview fills in by itself.
          </p>
          <div className="chip-row" style={{ marginBottom: "1rem" }}>
            <MailboxHealthWidget connection={connection} isLoading={mailboxLoading} />
          </div>
        </>
      )}

      <p style={{ marginTop: "1rem" }}>
        <Link to="/" className="btn btn--primary btn--sm">
          Go to the overview
          <ArrowRight />
        </Link>
      </p>

      <div className="stat-tile-label" style={{ margin: "1.25rem 0 0.5rem" }}>
        Later, when you need it
      </div>
      <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem" }}>
        <Link to="/domains" className="chip-row" style={{ textDecoration: "none" }}>
          <Globe size={14} /> Add more domains
        </Link>
        <Link to="/team" className="chip-row" style={{ textDecoration: "none" }}>
          <Users size={14} /> Invite your team
        </Link>
        <Link to="/settings/sign-in" className="chip-row" style={{ textDecoration: "none" }}>
          <KeyRound size={14} /> Sign in with Microsoft, Google or your own provider
        </Link>
        {domain && (
          <Link to={`/domains/${domain.id}/protection`} className="chip-row" style={{ textDecoration: "none" }}>
            <ShieldCheck size={14} /> Protection (preview): the steps to a strict policy
          </Link>
        )}
      </div>

      {org && user?.role === "org_admin" && (
        <div style={{ marginTop: "1.25rem", paddingTop: "0.75rem", borderTop: "1px solid var(--border)" }}>
          <div className="stat-tile-label" style={{ marginBottom: "0.3rem" }}>
            Help from an AI assistant (optional)
          </div>
          <p className="section-hint" style={{ marginTop: 0 }}>{ASK_AI_EXPLANATION}</p>
          <AskAiToggle org={org} />
        </div>
      )}

      <StepNav onBack={onBack} />
    </div>
  );
}
