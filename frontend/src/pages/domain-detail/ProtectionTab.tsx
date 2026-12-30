import { useState, type ReactNode } from "react";
import { useOutletContext } from "react-router-dom";
import { Check, ChevronDown, ChevronRight, Copy, RefreshCw } from "lucide-react";

import type {
  DelegationStatus,
  HitSender,
  HostedRecovery,
  PolicyChange,
  ProtectionAnalysis,
  ProtectionMode,
  ProtectionSender,
  ReviewStatus,
  SenderVerdict,
} from "../../api/protection";
import { POOL_KEY } from "../../api/protection";
import type { Domain } from "../../api/types";
import { useAuth } from "../../auth/AuthContext";
import CopyValue from "../../components/CopyValue";
import PolicyImpactChart from "../../components/domain/PolicyImpactChart";
import { useClipboardFeedback } from "../../hooks/useClipboardFeedback";
import {
  useApplyChange,
  useCheckDelegation,
  usePolicyChanges,
  useProtection,
  usePublishHostedRecord,
  useRefreshProtection,
  useReviewSender,
  useSetProtectionMode,
  useStepBack,
} from "../../hooks/useProtection";

type Role = "good" | "warning" | "serious" | "critical" | "neutral";

const VERDICTS: Record<SenderVerdict, { label: string; role: Role; hint: string }> = {
  yours: { label: "Yours", role: "good", hint: "Real mail that passes the checks." },
  misconfigured: { label: "Set up wrong", role: "warning", hint: "Real mail that a strict policy would stop until it is fixed." },
  forwarded: { label: "Forwarded", role: "neutral", hint: "Real mail passed on by a forwarder or mailing list." },
  forged: { label: "Forged", role: "critical", hint: "Likely somebody else using this domain's name." },
  unexplained: { label: "Unexplained", role: "serious", hint: "Not enough to tell. Stops every step up until you say whose it is." },
};

const MODES: Record<ProtectionMode, { label: string; hint: string }> = {
  off: { label: "Off", hint: "Advice only. No step is recorded and nothing is changed." },
  shadow: { label: "Shadow", hint: "Each step up is worked out and recorded. Nothing is changed." },
  live: { label: "Live", hint: "Each step up is published in DNS. If a known sender starts to fail, YADT steps back to the old record." },
};

const PATH: { policy: string; label: string }[] = [
  { policy: "none", label: "Watching" },
  { policy: "quarantine", label: "Quarantine" },
  { policy: "reject", label: "Reject" },
];

const DELEGATION: Record<DelegationStatus, { label: string; role: Role }> = {
  ok: { label: "Connected", role: "good" },
  empty: { label: "Empty: no DMARC record", role: "critical" },
  not_delegated: { label: "Not set up", role: "neutral" },
  wrong_target: { label: "Points somewhere else", role: "serious" },
  missing: { label: "No DMARC record yet", role: "serious" },
  lookup_failed: { label: "Lookup failed", role: "warning" },
  conflict: { label: "Another record is in the way", role: "serious" },
  inconsistent: { label: "DNS servers disagree", role: "warning" },
};

const CHANGE_STATUS: Record<PolicyChange["status"], { label: string; role: Role }> = {
  proposed: { label: "Proposed", role: "neutral" },
  applied: { label: "Published", role: "good" },
  verified: { label: "Published and checked", role: "good" },
  failed: { label: "Failed", role: "critical" },
  rolled_back: { label: "Stepped back", role: "warning" },
};

function when(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function errorText(error: unknown): string {
  return error instanceof Error && error.message ? error.message : "Something went wrong. Try again.";
}

export default function ProtectionTab() {
  const domain = useOutletContext<Domain>();
  const { user } = useAuth();
  const canManage = user?.role === "org_admin";
  const verified = domain.verification_status === "verified";
  const { data, isPending, isError, error, refetch } = useProtection(domain.id, verified);
  const refresh = useRefreshProtection(domain.id);

  if (!verified) {
    return <p className="empty-state">Protection starts once this domain is verified.</p>;
  }
  if (isPending) return <p className="muted">Loading…</p>;
  if (isError || !data) {
    return (
      <div className="alert alert--critical" role="alert">
        <div>Could not load protection for this domain: {errorText(error)}</div>
        <button type="button" className="btn btn--secondary btn--sm" style={{ marginTop: "0.5rem" }} onClick={() => void refetch()}>
          Try again
        </button>
      </div>
    );
  }

  const hasReports = data.senders.length > 0;

  return (
    <div className="protect-page">
      <div className="chip-row protect-toolbar">
        <span className="muted">
          <span className="badge badge--neutral" style={{ marginRight: "0.5rem" }}>Preview</span>
          Protection is new and may still change.{" "}
          {data.computed_at ? `Calculated ${when(data.computed_at)}` : `Last ${data.window_days} days of reports`}
        </span>
        {canManage && (
          <button type="button" className="btn btn--secondary btn--sm" disabled={refresh.isPending} onClick={() => refresh.mutate()}>
            <RefreshCw />
            {refresh.isPending ? "Recalculating…" : "Recalculate"}
          </button>
        )}
      </div>
      {refresh.isError && (
        <div className="alert alert--critical" role="alert">
          {errorText(refresh.error)}
        </div>
      )}

      <StatusCard domainId={domain.id} data={data} canManage={canManage} />

      {hasReports ? (
        <>
          <DecisionCard domainId={domain.id} data={data} canManage={canManage} />
          <ImpactCard data={data} />
          <SendersCard domainId={domain.id} data={data} canManage={canManage} />
        </>
      ) : (
        <div className="card">
          <p className="empty-state">No reports yet. Senders and the next step show up once reports for this domain come in.</p>
        </div>
      )}

      <HostedRecordCard domainId={domain.id} data={data} canManage={canManage} />
      <HistoryCard domainId={domain.id} domainName={data.domain} canStepBack={canManage && !!data.can_step_back} />
    </div>
  );
}

interface CardProps {
  domainId: string;
  data: ProtectionAnalysis;
  canManage: boolean;
}

function policyText(data: ProtectionAnalysis): string {
  const current = data.current_policy;
  const failed = data.published_record.lookup_failed;
  const effect = current
    ? `Mail that fails the checks is ${current === "none" ? "only reported, not stopped" : current === "quarantine" ? "sent to spam" : "refused"}.`
    : "";
  if (current && data.policy_source === "reports") {
    const why = failed ? "The record in DNS could not be looked up just now." : "No DMARC record was found in DNS.";
    return `${why} The latest reports show p=${current}, so that is used here. ${effect}`;
  }
  if (failed) return "The record in DNS could not be looked up just now.";
  if (!current) return "This domain has no DMARC record yet.";
  return `${effect}${data.policy_since ? ` Since ${data.policy_since}.` : ""}`;
}

function StatusCard({ domainId, data, canManage }: CardProps) {
  const setMode = useSetProtectionMode(domainId);
  const current = data.current_policy;

  return (
    <section className="card" aria-labelledby="protect-status">
      <h3 className="section-title" id="protect-status">
        Where this domain is
      </h3>
      <ol className="protect-path">
        {PATH.map((step) => (
          <li
            key={step.policy}
            className={`protect-step ${current === step.policy ? "protect-step--current" : ""}`}
            aria-current={current === step.policy ? "step" : undefined}
          >
            <span className="protect-step-label">{step.label}</span>
            <code>p={step.policy}</code>
          </li>
        ))}
      </ol>
      {data.published_record.hosted_empty ? (
        <div className="alert alert--critical protect-gap" role="alert">
          <strong>{data.domain} has no DMARC record now.</strong> The CNAME at _dmarc.{data.domain} points at the hosted
          record, and the hosted record is empty. See Hosted record on this page.
        </div>
      ) : (
        <p className="section-hint protect-gap">{policyText(data)}</p>
      )}

      <div className="field-row protect-mode">
        <label className="field-label" style={{ flex: "0 0 auto" }}>
          Mode
          {canManage ? (
            <select
              className="input"
              value={data.mode}
              disabled={setMode.isPending}
              onChange={(e) => setMode.mutate(e.target.value as ProtectionMode)}
            >
              {(Object.keys(MODES) as ProtectionMode[]).map((mode) => (
                <option key={mode} value={mode}>
                  {MODES[mode].label}
                </option>
              ))}
            </select>
          ) : (
            <span className="badge badge--neutral" style={{ justifySelf: "start" }}>
              {MODES[data.mode].label}
            </span>
          )}
        </label>
        <span className="secondary-text protect-mode-hint">{MODES[data.mode].hint}</span>
      </div>
      {setMode.isError && (
        <div className="alert alert--critical protect-gap" role="alert" style={{ marginBottom: 0 }}>
          {errorText(setMode.error)}
        </div>
      )}

      <p className="protect-dns secondary-text">
        <span className={`dot dot--${data.dns_changes_enabled ? "good" : "neutral"}`} aria-hidden="true" />
        {data.dns_changes_enabled
          ? "DNS changes are switched on for this organization."
          : "DNS changes are switched off for this organization. Only the platform admin can switch them on."}
      </p>
    </section>
  );
}

function RecordBlock({ record, label }: { record: string; label: string }) {
  const { copied, copy } = useClipboardFeedback();
  return (
    <div className="protect-record">
      <code aria-label={label}>{record}</code>
      <button type="button" className="btn btn--secondary btn--sm" onClick={() => void copy(record)}>
        {copied ? <Check /> : <Copy />}
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

/** A question in the page, in place of a browser dialog. */
function Confirm({
  children,
  confirmLabel,
  pending,
  onConfirm,
  onCancel,
}: {
  children: ReactNode;
  confirmLabel: string;
  pending: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  return (
    <div className="protect-confirm" role="group" aria-label="Confirm">
      <div>{children}</div>
      <div className="field-row" style={{ marginTop: "0.6rem" }}>
        <button type="button" className="btn btn--primary btn--sm" disabled={pending} onClick={onConfirm}>
          {confirmLabel}
        </button>
        <button type="button" className="btn btn--ghost btn--sm" disabled={pending} onClick={onCancel} autoFocus>
          Cancel
        </button>
      </div>
    </div>
  );
}

function decisionTitle(data: ProtectionAnalysis): { title: string; role: Role } {
  const { action, policy } = data.decision;
  if (action === "step_up") return { title: `Ready to step up to p=${policy}`, role: "good" };
  if (action === "step_back") return { title: `Step back to p=${policy}`, role: "serious" };
  return { title: `Stay at p=${data.current_policy ?? "none"} for now`, role: "neutral" };
}

const NEXT_POLICY: Record<string, string> = { none: "quarantine", quarantine: "reject" };

function nameList(names: string[]): string {
  if (names.length <= 3) return names.join(names.length === 2 ? " and " : ", ").replace(/, ([^,]*)$/, " and $1");
  return `${names.slice(0, 2).join(", ")} and ${names.length - 2} others`;
}

/** What the next step up would cost; null when nothing or when there is no next step. */
function lossText(data: ProtectionAnalysis): string | null {
  const loss = data.decision.expected_loss ?? 0;
  const next = NEXT_POLICY[data.current_policy ?? "none"];
  if (loss <= 0 || !next || data.decision.action === "step_back") return null;
  const n = loss < 1 ? 1 : Math.round(loss);
  const from = data.decision.loss_senders?.length ? ` from ${nameList(data.decision.loss_senders)}` : "";
  return `About ${n.toLocaleString()} ${n === 1 ? "message" : "messages"} a month${from} would be hit at p=${next}.`;
}

function DecisionCard({ domainId, data, canManage }: CardProps) {
  const [confirming, setConfirming] = useState(false);
  const apply = useApplyChange(domainId);
  const { title, role } = decisionTitle(data);
  const change = data.latest_change;
  const record = data.proposed_record;
  const canApply = canManage && !!data.can_apply && !!change && !!record;
  const failed = apply.data?.status === "failed";
  const loss = lossText(data);

  return (
    <section className="card" aria-labelledby="protect-decision">
      <div className="chip-row" style={{ marginBottom: "0.5rem" }}>
        <span className={`dot dot--${role}`} aria-hidden="true" />
        <h3 className="section-title" id="protect-decision" style={{ margin: 0 }}>
          {title}
        </h3>
      </div>
      {data.decision.reasons.length > 0 && (
        <ul className="protect-reasons">
          {data.decision.reasons.map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
      )}
      {loss && <p className="secondary-text">{loss}</p>}

      {record && (
        <>
          <div className="stat-tile-label protect-gap">Record to publish at _dmarc.{data.domain}</div>
          <RecordBlock record={record} label="Proposed record" />
        </>
      )}

      {record && data.mode === "off" && (
        <p className="secondary-text protect-gap">Mode is Off: this step up is not recorded. Copy the record to publish it yourself.</p>
      )}
      {record && data.mode === "shadow" && !data.dns_changes_enabled && (
        <p className="secondary-text protect-gap">Shadow mode: nothing is changed. Copy the record to publish it yourself.</p>
      )}

      {canApply && !confirming && !(apply.isSuccess && apply.variables === change.id) && (
        <button type="button" className="btn btn--primary protect-gap" onClick={() => setConfirming(true)}>
          Publish this record now
        </button>
      )}
      {canApply && confirming && (
        <Confirm
          confirmLabel={apply.isPending ? "Publishing…" : "Yes, publish it"}
          pending={apply.isPending}
          onCancel={() => setConfirming(false)}
          onConfirm={() => apply.mutate(change.id, { onSettled: () => setConfirming(false) })}
        >
          This changes the DMARC record of <strong>{data.domain}</strong> in DNS to p={data.decision.policy}. YADT steps back
          to the old record if a known sender starts to fail.
        </Confirm>
      )}
      {record && !data.can_apply && data.cannot_apply_reason && data.dns_changes_enabled && data.mode !== "off" && !apply.isError && (
        <p className="secondary-text protect-gap">{data.cannot_apply_reason}</p>
      )}
      {apply.isError && (
        <div className="alert alert--critical protect-gap" role="alert" style={{ marginBottom: 0 }}>
          {errorText(apply.error)}
        </div>
      )}
      {apply.isSuccess && (
        <div className={`alert alert--${failed ? "critical" : "good"} protect-gap`} role="status" style={{ marginBottom: 0 }}>
          {failed ? `The record was not changed. ${apply.data.error ?? ""}` : "The record is published."}
        </div>
      )}
    </section>
  );
}

function ImpactCard({ data }: { data: ProtectionAnalysis }) {
  const available = (["quarantine", "reject"] as const).filter((p) => data.policies[p]);
  const preferred = data.decision.policy === "reject" || data.current_policy === "reject" ? "reject" : "quarantine";
  const [chosen, setChosen] = useState<"quarantine" | "reject">(preferred);
  const policy = available.includes(chosen) ? chosen : available[0];
  const impact = policy ? data.policies[policy] : undefined;
  if (!policy || !impact) return null;

  const tiles: { label: string; value: number; tone?: string }[] = [
    { label: "Messages of real senders hit", value: impact.real_hit, tone: impact.real_hit === 0 ? "var(--good-text)" : "var(--critical-text)" },
    { label: "Forwarded messages hit", value: impact.forwarded_hit },
    { label: "Forgeries blocked", value: impact.forged_blocked },
    { label: "Unexplained messages hit", value: impact.unexplained_hit },
  ];

  return (
    <section className="card" aria-labelledby="protect-impact">
      <div className="card-header protect-wrap">
        <h3 id="protect-impact">What a strict policy would have hit</h3>
        {available.length > 1 && (
          <div className="protect-toggle" role="group" aria-label="Policy to try">
            {available.map((p) => (
              <button
                key={p}
                type="button"
                className={`btn btn--sm ${p === policy ? "btn--primary" : "btn--secondary"}`}
                aria-pressed={p === policy}
                onClick={() => setChosen(p)}
              >
                p={p}
              </button>
            ))}
          </div>
        )}
      </div>
      <p className="section-hint">
        p={policy} tried on the reports of the last {data.window_days} days. The first number should be 0 before a step up.
      </p>
      <dl className="protect-tiles">
        {tiles.map((tile) => (
          <div key={tile.label}>
            <dt className="stat-tile-label">{tile.label}</dt>
            <dd className="stat-tile-value num" style={{ color: tile.tone }}>
              {tile.value.toLocaleString()}
            </dd>
          </div>
        ))}
      </dl>
      <PolicyImpactChart byDay={impact.by_day} today={data.today} windowDays={data.window_days} policy={policy} />
    </section>
  );
}

function hitWhy(sender: HitSender, domain: string): string {
  if (sender.why === "failing") return "It passed before.";
  if (sender.why === "own_name") return `A server named in ${domain}.`;
  return "You approved it.";
}

function usualFailures(rate: number | null | undefined): string | null {
  if (!rate || rate <= 0) return null;
  const pct = Math.round(rate * 100);
  return pct < 1 ? "Usually fails less than 1% of its mail." : `Usually fails about ${pct}% of its mail.`;
}

function SendersCard({ domainId, data, canManage }: CardProps) {
  const [open, setOpen] = useState<string | null>(null);
  const review = useReviewSender(domainId);
  const reviews = data.reviews ?? {};
  const newSenders = data.new_senders ?? [];
  const hit = data.attention ?? [];

  return (
    <section className="card" aria-labelledby="protect-senders">
      <h3 className="section-title" id="protect-senders">
        Senders
      </h3>
      <p className="section-hint">Everything that sent mail as {data.domain} in the last {data.window_days} days.</p>
      {newSenders.length > 0 && (
        <div className="alert alert--warning" role="status">
          <strong>New since the policy became strict.</strong> Say whether each is yours:
          <ul className="protect-reasons">
            {newSenders.map((sender) => (
              <li key={sender.key}>
                {sender.name}: {sender.messages.toLocaleString()} {sender.messages === 1 ? "message" : "messages"} failed, first
                seen {sender.first_day}.
              </li>
            ))}
          </ul>
        </div>
      )}
      {hit.length > 0 && (
        <div className="alert alert--critical" role="status">
          <strong>Hit by the current policy.</strong> Real mail that p={data.current_policy} stops, counted over the last 30 days:
          <ul className="protect-reasons">
            {hit.map((sender) => (
              <li key={sender.key}>
                {sender.name}: {sender.messages.toLocaleString()} {sender.messages === 1 ? "message" : "messages"}, since{" "}
                {sender.since}. {hitWhy(sender, data.domain)}
              </li>
            ))}
          </ul>
        </div>
      )}
      <ul className="protect-list">
        {data.senders.map((sender) => (
          <SenderRow
            key={sender.key}
            sender={sender}
            review={reviews[sender.key]}
            open={open === sender.key}
            onToggle={() => setOpen(open === sender.key ? null : sender.key)}
            canManage={canManage}
            pending={review.isPending}
            error={review.isError && review.variables?.sender_key === sender.key ? errorText(review.error) : null}
            onReview={(status) => review.mutate({ sender_key: sender.key, status })}
          />
        ))}
      </ul>
    </section>
  );
}

function SenderRow({
  sender,
  review,
  open,
  onToggle,
  canManage,
  pending,
  error,
  onReview,
}: {
  sender: ProtectionSender;
  review: ReviewStatus | undefined;
  open: boolean;
  onToggle: () => void;
  canManage: boolean;
  pending: boolean;
  error: string | null;
  onReview: (status: "approved" | "blocked" | null) => void;
}) {
  const verdict = VERDICTS[sender.verdict] ?? { label: sender.verdict, role: "neutral" as Role, hint: "" };
  const passPct = sender.volume > 0 ? Math.round((sender.passing / sender.volume) * 100) : null;
  const pooled = sender.key === POOL_KEY;
  const usual = usualFailures(sender.baseline_rate);
  const panelId = `protect-sender-${sender.key.replace(/[^a-z0-9]+/gi, "-")}`;

  return (
    <li className="protect-row">
      <button type="button" className="protect-row-head" aria-expanded={open} aria-controls={panelId} onClick={onToggle}>
        {open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
        <span className="protect-row-name">
          <strong>{sender.name}</strong>
          {sender.kind && <span className="muted"> · {sender.kind}</span>}
        </span>
        <span className={`badge badge--${verdict.role} protect-verdict`}>{verdict.label}</span>
        <span className="protect-row-numbers muted num">
          <span>{sender.volume.toLocaleString()} msgs</span>
          <span>{passPct === null ? "—" : `${passPct}% pass`}</span>
          <span>{sender.last_day ? `last ${sender.last_day}` : "—"}</span>
        </span>
      </button>
      {open && (
        <div className="protect-row-body" id={panelId}>
          {verdict.hint && <p className="secondary-text">{verdict.hint}</p>}
          {sender.reasons.length > 0 && (
            <ul className="protect-reasons">
              {sender.reasons.map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>
          )}
          {sender.fix && (
            <p className="protect-fix">
              <strong>Fix:</strong> {sender.fix}
            </p>
          )}
          <p className="muted protect-row-meta">
            Seen on {sender.days_seen} {sender.days_seen === 1 ? "day" : "days"}
            {sender.first_day ? `, first ${sender.first_day}` : ""} · {sender.ips} {sender.ips === 1 ? "address" : "addresses"}
            {usual ? ` · ${usual}` : ""}
          </p>
          {canManage && (
            <div className="field-row">
              {!pooled && review !== "approved" && (
                <button type="button" className="btn btn--secondary btn--sm" disabled={pending} onClick={() => onReview("approved")}>
                  It is mine
                </button>
              )}
              {review !== "blocked" && (
                <button type="button" className="btn btn--secondary btn--sm" disabled={pending} onClick={() => onReview("blocked")}>
                  Not mine
                </button>
              )}
              {(review === "approved" || review === "blocked") && (
                <button type="button" className="btn btn--ghost btn--sm" disabled={pending} onClick={() => onReview(null)}>
                  Undo
                </button>
              )}
            </div>
          )}
          {error && (
            <div className="alert alert--critical protect-gap" role="alert" style={{ marginBottom: 0 }}>
              {error}
            </div>
          )}
        </div>
      )}
    </li>
  );
}

function HostedRecordCard({ domainId, data, canManage }: CardProps) {
  const check = useCheckDelegation(domainId);
  const publish = usePublishHostedRecord(domainId);
  const delegation = data.delegation;
  if (!delegation) return null;
  const status = delegation.status ? DELEGATION[delegation.status] : null;

  if (data.hosted_configured === false) {
    return (
      <section className="card" aria-labelledby="protect-hosted">
        <div className="card-header protect-wrap">
          <h3 id="protect-hosted">Hosted record</h3>
          <span className="badge badge--neutral">Not set up on this server</span>
        </div>
        <p className="section-hint">
          With a hosted record, one CNAME at _dmarc.{data.domain} lets the record be changed without access to this domain's
          DNS.
        </p>
        <p>
          This server cannot do that yet. Whoever runs the server sets <code>HOSTED_DMARC_DOMAIN</code>,{" "}
          <code>CLOUDFLARE_API_TOKEN</code> and <code>CLOUDFLARE_ZONE_ID</code> in its settings.
        </p>
      </section>
    );
  }
  const empty = delegation.status === "empty";
  // Before the CNAME exists: copy the record first, then create the CNAME.
  const steps = !delegation.status || ["not_delegated", "wrong_target", "missing"].includes(delegation.status);
  const copied = delegation.copied === true || delegation.prepared === true;
  const record = delegation.copy_record ?? data.published_record.raw;
  const first = delegation.copy_first === true;
  const blocked = !!delegation.detail && delegation.status !== "ok" && !copied;
  const done = publish.data?.change;

  return (
    <section className="card" aria-labelledby="protect-hosted">
      <div className="card-header protect-wrap">
        <h3 id="protect-hosted">Hosted record</h3>
        <span className={`badge badge--${status?.role ?? "neutral"}`}>{status?.label ?? "Not checked yet"}</span>
      </div>
      <p className="section-hint">
        One CNAME at _dmarc.{data.domain}, created once, lets the record be changed without access to this domain's DNS.
      </p>

      {empty && (
        <>
          <div className="alert alert--critical" role="alert">
            <strong>{data.domain} has no DMARC record now.</strong> The CNAME at _dmarc.{data.domain} points at the hosted
            record, and the hosted record is empty.
            {delegation.detail && <div className="protect-gap">{delegation.detail}</div>}
          </div>
          {delegation.recovery && (
            <Recovery
              recovery={delegation.recovery}
              domain={data.domain}
              canPublish={canManage && delegation.recovery.can_publish}
              pending={publish.isPending}
              onPublish={(value) => publish.mutate(value)}
            />
          )}
        </>
      )}
      {!empty && delegation.detail && !steps && (
        <div className={`alert alert--${blocked ? "critical" : "good"}`} role={blocked ? "alert" : "status"}>
          {delegation.detail}
        </div>
      )}
      {done && (
        <div className={`alert alert--${done.status === "verified" ? "good" : "critical"}`} role="status">
          {done.status === "verified" ? "The record is published." : `The record was not published. ${done.error ?? ""}`}
        </div>
      )}
      {publish.isError && (
        <div className="alert alert--critical" role="alert">
          {errorText(publish.error)}
        </div>
      )}

      {steps && (
        <ol className="protect-steps">
          <li>
            <div className="protect-steps-title">{first ? "Start with a first record" : "Copy the current record"}</div>
            {record ? (
              <>
                <p className="secondary-text">
                  {first
                    ? "This domain has no DMARC record. The hosted record starts with this one:"
                    : "The hosted record has to hold the record this domain publishes now:"}
                </p>
                <RecordBlock record={record} label={first ? "First record" : "Current record"} />
              </>
            ) : (
              <p className="protect-fix">{delegation.copy_note ?? "This domain has no DMARC record to copy."}</p>
            )}
            {blocked && (
              <div className="alert alert--critical protect-gap" role="alert" style={{ marginBottom: 0 }}>
                {delegation.detail}
              </div>
            )}
            {copied && (
              <div className="alert alert--good protect-gap" role="status" style={{ marginBottom: 0 }}>
                {first
                  ? "The record is in the hosted record. It is published once the CNAME exists."
                  : "The record is copied. Creating the CNAME now changes nothing for receivers."}
              </div>
            )}
            {!copied && record && !data.dns_changes_enabled && (
              <p className="secondary-text protect-gap">
                DNS changes are switched off for this organization, so the record cannot be copied.
              </p>
            )}
            {!copied && record && canManage && data.dns_changes_enabled && (
              <button type="button" className="btn btn--primary btn--sm protect-gap" disabled={check.isPending} onClick={() => check.mutate()}>
                {check.isPending ? "Copying…" : first ? "Use this record" : "Copy the record"}
              </button>
            )}
          </li>
          <li className={copied ? undefined : "protect-steps-off"} aria-disabled={!copied}>
            <div className="protect-steps-title">Create the CNAME</div>
            {!copied && <p className="protect-steps-wait">Do step 1 first.</p>}
            <div inert={!copied}>
              {delegation.instruction && <p className="protect-instruction">{delegation.instruction}</p>}
              {delegation.target && (
                <div className="protect-gap">
                  <CopyValue label="CNAME target" value={delegation.target} />
                </div>
              )}
            </div>
          </li>
        </ol>
      )}
      {!steps && delegation.instruction && <p className="protect-instruction">{delegation.instruction}</p>}
      {!steps && delegation.target && (
        <div className="protect-gap">
          <CopyValue label="CNAME target" value={delegation.target} />
        </div>
      )}

      <div className="field-row protect-gap">
        {canManage && (
          <button type="button" className="btn btn--secondary btn--sm" disabled={check.isPending} onClick={() => check.mutate()}>
            <RefreshCw />
            {check.isPending ? "Checking…" : "Check again"}
          </button>
        )}
        {delegation.checked_at && <span className="muted">Checked {when(delegation.checked_at)}</span>}
      </div>
      {check.isError && (
        <div className="alert alert--critical protect-gap" role="alert" style={{ marginBottom: 0 }}>
          {errorText(check.error)}
        </div>
      )}
    </section>
  );
}

/** The record an empty hosted record gets back. */
function Recovery({
  recovery,
  domain,
  canPublish,
  pending,
  onPublish,
}: {
  recovery: HostedRecovery;
  domain: string;
  canPublish: boolean;
  pending: boolean;
  onPublish: (record: string) => void;
}) {
  const [confirming, setConfirming] = useState(false);
  const record = recovery.record;
  if (!record) return recovery.detail ? <p className="protect-fix">{recovery.detail}</p> : null;

  return (
    <>
      <p>
        {recovery.source === "reports"
          ? "YADT never saw this domain's record. Check this one before publishing."
          : `The last record YADT saw${recovery.seen_at ? `, on ${when(recovery.seen_at)}` : ""}:`}
      </p>
      <RecordBlock record={record} label="Record to put back" />
      {recovery.detail && <p className="protect-fix protect-gap">{recovery.detail}</p>}
      {canPublish && !confirming && (
        <button type="button" className="btn btn--primary protect-gap" onClick={() => setConfirming(true)}>
          Publish this record
        </button>
      )}
      {canPublish && confirming && (
        <Confirm
          confirmLabel={pending ? "Publishing…" : "Yes, publish it"}
          pending={pending}
          onCancel={() => setConfirming(false)}
          onConfirm={() => onPublish(record)}
        >
          This makes the record above the DMARC record of <strong>{domain}</strong>.
        </Confirm>
      )}
    </>
  );
}

function changeTitle(change: PolicyChange): string {
  const target = change.new_policy ? `p=${change.new_policy}` : "the previous record";
  if (change.kind === "restore") return `Record put back at the empty hosted record (${target})`;
  return change.kind === "step_back" ? `Step back to ${target}` : `Step up to ${target}`;
}

function HistoryCard({ domainId, domainName, canStepBack }: { domainId: string; domainName: string; canStepBack: boolean }) {
  const { data, isPending, isError, error, hasNextPage, isFetchingNextPage, fetchNextPage } = usePolicyChanges(domainId);
  const [confirming, setConfirming] = useState(false);
  const stepBack = useStepBack(domainId);
  const changes = data?.pages.flatMap((page) => page.changes) ?? [];
  // The newest change that reached DNS: a step up there can be undone.
  const inDns = changes.find((c) => c.kind !== "restore" && (c.status === "applied" || c.status === "verified"));
  const undoable = inDns?.kind === "step_up" ? inDns.id : null;

  return (
    <section className="card" aria-labelledby="protect-history">
      <h3 className="section-title" id="protect-history">
        History
      </h3>
      {isPending && <p className="muted">Loading…</p>}
      {isError && (
        <div className="alert alert--critical" role="alert" style={{ marginBottom: 0 }}>
          {errorText(error)}
        </div>
      )}
      {data && changes.length === 0 && <p className="empty-state">No changes yet.</p>}
      {changes.length > 0 && (
        <ul className="protect-list">
          {changes.map((change) => {
            const status = CHANGE_STATUS[change.status] ?? { label: change.status, role: "neutral" as Role };
            return (
              <li key={change.id} className="protect-row protect-change">
                <div className="chip-row">
                  <strong>{changeTitle(change)}</strong>
                  <span className={`badge badge--${status.role}`}>{status.label}</span>
                  {change.mode === "shadow" && <span className="badge badge--neutral">Shadow: nothing changed</span>}
                  <span className="muted protect-change-when">
                    {when(change.applied_at ?? change.created_at)}
                    {change.actor ? ` · ${change.actor === "engine" ? "automatic" : change.actor}` : ""}
                  </span>
                </div>
                {change.reasons && change.reasons.length > 0 && (
                  <ul className="protect-reasons">
                    {change.reasons.map((reason) => (
                      <li key={reason}>{reason}</li>
                    ))}
                  </ul>
                )}
                {change.error && <p className="protect-error">{change.error}</p>}
                {(change.old_record || change.new_record) && (
                  <details className="protect-details">
                    <summary>Records</summary>
                    <dl>
                      <dt>Before</dt>
                      <dd>
                        <code>{change.old_record ?? "no record"}</code>
                      </dd>
                      <dt>After</dt>
                      <dd>
                        <code>{change.new_record ?? "no record"}</code>
                      </dd>
                    </dl>
                  </details>
                )}
                {canStepBack && change.id === undoable && !confirming && (
                  <button type="button" className="btn btn--secondary btn--sm protect-gap" onClick={() => setConfirming(true)}>
                    Step back to the previous record
                  </button>
                )}
                {canStepBack && change.id === undoable && confirming && (
                  <Confirm
                    confirmLabel={stepBack.isPending ? "Stepping back…" : "Yes, step back"}
                    pending={stepBack.isPending}
                    onCancel={() => setConfirming(false)}
                    onConfirm={() => stepBack.mutate(undefined, { onSettled: () => setConfirming(false) })}
                  >
                    This puts the DMARC record of <strong>{domainName}</strong> back to{" "}
                    {change.old_policy ? `p=${change.old_policy}` : "what it was"}:
                    {change.old_record && <code className="protect-confirm-record">{change.old_record}</code>}
                  </Confirm>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {stepBack.isError && (
        <div className="alert alert--critical protect-gap" role="alert" style={{ marginBottom: 0 }}>
          {errorText(stepBack.error)}
        </div>
      )}
      {hasNextPage && (
        <button
          type="button"
          className="btn btn--secondary btn--sm protect-gap"
          disabled={isFetchingNextPage}
          onClick={() => void fetchNextPage()}
        >
          {isFetchingNextPage ? "Loading…" : "Show older"}
        </button>
      )}
    </section>
  );
}
