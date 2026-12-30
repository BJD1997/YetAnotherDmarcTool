import { useEffect, useState } from "react";
import { useOutletContext, useSearchParams } from "react-router-dom";
import { ChevronDown, ChevronRight } from "lucide-react";
import type { Domain } from "../../api/types";
import type { TlsRptFilters, TlsRptReportRow, TlsRptSenderSummary, TlsRptSummary } from "../../api/dmarc";
import { TLS_RPT_RESULT_TYPES, tlsRptFilterQuery } from "../../api/dmarc";
import { DATE_RANGE_PRESETS } from "../../api/overview";
import { Stat } from "../../components/domain/shared";
import { LoadMoreButton } from "../../components/shared/LoadMoreButton";
import { useTlsReportRows, useTlsReportSummary, useTlsReportsBySender } from "../../hooks/useTlsReports";
import LeftOutReportsNotice from "../../components/domain/LeftOutReportsNotice";

const GROUPINGS = [
  { key: "day", label: "Day" },
  { key: "sender", label: "Reporting org" },
] as const;
type Grouping = (typeof GROUPINGS)[number]["key"];

export default function DomainTlsReports() {
  const domain = useOutletContext<Domain>();
  const domainId = domain.id;
  const [params, setParams] = useSearchParams();
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const grouping: Grouping = (params.get("group") as Grouping) || "day";
  const filters: TlsRptFilters = {
    date_from: params.get("date_from") || undefined,
    date_to: params.get("date_to") || undefined,
    org_name: params.get("org_name") || undefined,
    result_type: params.get("result_type") || undefined,
    failures_only: params.get("failures_only") === "1",
  };
  const filterQS = tlsRptFilterQuery(filters);
  const hasActiveFilters =
    filters.date_from !== undefined ||
    filters.date_to !== undefined ||
    filters.org_name !== undefined ||
    filters.result_type !== undefined ||
    filters.failures_only === true;

  // Applies one or more param changes atomically against the CURRENT `params`
  // snapshot. setFilter (single key) is a thin wrapper around this — the
  // batched form exists for the quick-pick range buttons, which must set
  // date_from and date_to together: two sequential setFilter calls would each
  // rebuild from the same pre-navigation `params` snapshot, so the second
  // call would silently clobber the first's change.
  function setFilters(updates: Record<string, string>) {
    const next = new URLSearchParams(params);
    for (const [key, value] of Object.entries(updates)) {
      if (value) next.set(key, value);
      else next.delete(key);
    }
    setParams(next, { replace: true });
  }

  function setFilter(key: string, value: string) {
    setFilters({ [key]: value });
  }

  const summaryQuery = useTlsReportSummary(domainId, filterQS);
  const reportsQuery = useTlsReportRows(domainId, filterQS, grouping === "day");
  const bySenderQuery = useTlsReportsBySender(domainId, filterQS, grouping === "sender");

  const allRows = reportsQuery.data?.pages.flatMap((p) => p.reports) ?? [];
  const days = groupByDay(allRows);

  return (
    <section>
      <div className="page-header">
        <div>
          <h2>TLS delivery reports</h2>
        </div>
      </div>

      <LeftOutReportsNotice domainId={domainId} types={["TLS-RPT"]} />

      <FilterBar
        filters={filters}
        grouping={grouping}
        onFilterChange={setFilter}
        onDateRangeChange={(from, to) => setFilters({ date_from: from, date_to: to })}
        onGroupingChange={(g) => setFilter("group", g)}
      />

      <SummaryBar summary={summaryQuery.data} isLoading={summaryQuery.isLoading} />

      {grouping === "day" ? (
        <>
          {reportsQuery.isLoading && <p className="muted">Loading…</p>}
          {reportsQuery.isSuccess && days.length === 0 && (
            <p className="empty-state">
              {hasActiveFilters
                ? "No TLS-RPT reports match these filters."
                : "No TLS-RPT reports received yet for this domain."}
            </p>
          )}

          {summaryQuery.data && reportsQuery.data && (
            <p className="muted" style={{ fontSize: "0.85rem" }}>
              Showing {allRows.length.toLocaleString()} of {summaryQuery.data.total_reports.toLocaleString()}
            </p>
          )}

          {days.map((day) => (
            <div key={day.date} className="card" style={{ padding: 0, overflow: "hidden" }}>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  padding: "0.75rem 1.1rem",
                  background: "var(--plane)",
                  borderBottom: "1px solid var(--border)",
                  flexWrap: "wrap",
                  gap: "0.4rem",
                }}
              >
                <strong style={{ fontSize: "0.9rem" }}>
                  {new Date(day.date).toLocaleDateString(undefined, { weekday: "long", year: "numeric", month: "long", day: "numeric" })}
                </strong>
                <span className="muted num" style={{ fontSize: "0.8rem" }}>
                  {day.rows.length} report{day.rows.length === 1 ? "" : "s"} · {day.successful} successful · {day.failed} failed
                </span>
              </div>
              {day.rows.map((row) => (
                <div key={row.id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <div
                    role="button"
                    tabIndex={0}
                    aria-expanded={expandedId === row.id}
                    onClick={() => setExpandedId(expandedId === row.id ? null : row.id)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setExpandedId(expandedId === row.id ? null : row.id);
                      }
                    }}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      padding: "0.65rem 1.1rem",
                      cursor: "pointer",
                      gap: "0.75rem",
                      flexWrap: "wrap",
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: "0.4rem" }}>
                      {expandedId === row.id ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                      <strong style={{ fontSize: "0.88rem" }}>{row.org_name}</strong>
                      <span className="muted" style={{ fontSize: "0.82rem" }}>
                        policy: {row.policy_type}
                      </span>
                    </div>
                    <div className="num" style={{ display: "flex", gap: "1rem", alignItems: "center", fontSize: "0.82rem" }}>
                      <span>{row.successful_session_count.toLocaleString()} successful</span>
                      {row.failed_session_count > 0 ? (
                        <span className="badge badge--critical">{row.failed_session_count.toLocaleString()} failed</span>
                      ) : (
                        <span className="badge badge--good">0 failed</span>
                      )}
                    </div>
                  </div>
                  {expandedId === row.id && (
                    <div style={{ padding: "0.75rem 1.1rem 1rem 2.3rem", background: "var(--plane)", borderTop: "1px solid var(--border)" }}>
                      <FailureDetails details={row.failure_details} />
                    </div>
                  )}
                </div>
              ))}
            </div>
          ))}

          <LoadMoreButton
            hasNextPage={reportsQuery.hasNextPage}
            isFetchingNextPage={reportsQuery.isFetchingNextPage}
            onClick={() => reportsQuery.fetchNextPage()}
          />
        </>
      ) : (
        <BySenderTable rows={bySenderQuery.data} isLoading={bySenderQuery.isLoading} hasActiveFilters={hasActiveFilters} />
      )}
    </section>
  );
}

function groupByDay(rows: TlsRptReportRow[]): { date: string; rows: TlsRptReportRow[]; successful: number; failed: number }[] {
  const byDate = new Map<string, TlsRptReportRow[]>();
  for (const row of rows) {
    const date = row.date_range_begin.slice(0, 10);
    const existing = byDate.get(date);
    if (existing) existing.push(row);
    else byDate.set(date, [row]);
  }
  return Array.from(byDate.entries())
    .sort((a, b) => b[0].localeCompare(a[0]))
    .map(([date, dayRows]) => ({
      date,
      rows: dayRows,
      successful: dayRows.reduce((sum, r) => sum + r.successful_session_count, 0),
      failed: dayRows.reduce((sum, r) => sum + r.failed_session_count, 0),
    }));
}

function FailureDetails({ details }: { details: TlsRptReportRow["failure_details"] }) {
  if (details.length === 0) return <p className="muted" style={{ margin: 0, fontSize: "0.85rem" }}>No failures reported.</p>;

  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th>Result type</th>
            <th>Failed sessions</th>
            <th>Receiving MX</th>
            <th>Receiving IP</th>
            <th>Sending MTA IP</th>
          </tr>
        </thead>
        <tbody>
          {details.map((d, i) => (
            <tr key={i}>
              <td>{d.result_type}</td>
              <td className="num">{d.failed_session_count.toLocaleString()}</td>
              <td style={{ fontFamily: "var(--font-mono)", fontSize: "0.8rem" }}>{d.receiving_mx_hostname ?? "—"}</td>
              <td style={{ fontFamily: "var(--font-mono)", fontSize: "0.8rem" }}>{d.receiving_ip ?? "—"}</td>
              <td style={{ fontFamily: "var(--font-mono)", fontSize: "0.8rem" }}>{d.sending_mta_ip ?? "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function quickRangeDates(days: number): { from: string; to: string } {
  const to = new Date();
  const from = new Date();
  from.setDate(from.getDate() - (days - 1));
  return { from: from.toISOString().slice(0, 10), to: to.toISOString().slice(0, 10) };
}

function FilterBar({
  filters,
  grouping,
  onFilterChange,
  onDateRangeChange,
  onGroupingChange,
}: {
  filters: TlsRptFilters;
  grouping: Grouping;
  onFilterChange: (key: string, value: string) => void;
  onDateRangeChange: (from: string, to: string) => void;
  onGroupingChange: (grouping: Grouping) => void;
}) {
  const [orgName, setOrgName] = useState(filters.org_name ?? "");

  useEffect(() => {
    setOrgName(filters.org_name ?? "");
  }, [filters.org_name]);

  return (
    <div className="card">
      <div className="field-row" style={{ marginBottom: "0.6rem" }}>
        <label style={{ display: "flex", alignItems: "center", gap: "0.4rem", fontSize: "0.85rem" }}>
          From
          <input
            type="date"
            className="input"
            value={filters.date_from ?? ""}
            onChange={(e) => onFilterChange("date_from", e.target.value)}
          />
        </label>
        <label style={{ display: "flex", alignItems: "center", gap: "0.4rem", fontSize: "0.85rem" }}>
          To
          <input
            type="date"
            className="input"
            value={filters.date_to ?? ""}
            onChange={(e) => onFilterChange("date_to", e.target.value)}
          />
        </label>
        <select className="input" value={filters.result_type ?? ""} onChange={(e) => onFilterChange("result_type", e.target.value)}>
          <option value="">Any result type</option>
          {TLS_RPT_RESULT_TYPES.map((rt) => (
            <option key={rt} value={rt}>
              {rt}
            </option>
          ))}
        </select>
        <label style={{ display: "flex", alignItems: "center", gap: "0.4rem", fontSize: "0.85rem" }}>
          <input
            type="checkbox"
            checked={filters.failures_only ?? false}
            onChange={(e) => onFilterChange("failures_only", e.target.checked ? "1" : "")}
          />
          Failures only
        </label>
      </div>
      <div className="chip-row" style={{ marginBottom: "0.6rem" }}>
        <span className="muted" style={{ fontSize: "0.8rem" }}>
          Quick range:
        </span>
        {DATE_RANGE_PRESETS.map((d) => (
          <button
            key={d}
            type="button"
            className="btn btn--ghost btn--sm"
            onClick={() => {
              const { from, to } = quickRangeDates(d);
              onDateRangeChange(from, to);
            }}
          >
            Last {d} days
          </button>
        ))}
      </div>
      <form
        className="field-row"
        style={{ marginBottom: "0.6rem" }}
        onSubmit={(e) => {
          e.preventDefault();
          onFilterChange("org_name", orgName);
        }}
      >
        <label style={{ display: "flex", alignItems: "center", gap: "0.4rem", fontSize: "0.85rem" }}>
          Reporting org
          <input className="input" placeholder="e.g. google" value={orgName} onChange={(e) => setOrgName(e.target.value)} />
        </label>
        <button type="submit" className="btn btn--secondary btn--sm">
          Apply
        </button>
      </form>
      <div className="chip-row">
        <span className="muted" style={{ fontSize: "0.8rem" }}>
          Group by:
        </span>
        {GROUPINGS.map((g) => (
          <button
            key={g.key}
            className="btn btn--ghost btn--sm"
            style={grouping === g.key ? { background: "var(--accent-wash)", color: "var(--accent)" } : undefined}
            onClick={() => onGroupingChange(g.key)}
          >
            {g.label}
          </button>
        ))}
      </div>
    </div>
  );
}

function SummaryBar({ summary, isLoading }: { summary: TlsRptSummary | undefined; isLoading: boolean }) {
  if (isLoading) return <p className="muted">Loading summary…</p>;
  if (!summary || summary.total_reports === 0) return null;

  return (
    <div className="card">
      <div className="stat-row">
        <Stat label="Reports" value={summary.total_reports.toLocaleString()} />
        <Stat label="Successful sessions" value={summary.total_successful_sessions.toLocaleString()} />
        <Stat label="Failed sessions" value={summary.total_failed_sessions.toLocaleString()} />
        <Stat label="Failure rate" value={summary.failure_rate_pct !== null ? `${summary.failure_rate_pct}%` : "—"} />
        <Stat label="Reporting orgs" value={summary.distinct_reporting_orgs.toLocaleString()} />
      </div>
      <div className="chip-row" style={{ marginTop: "0.6rem" }}>
        {summary.policy_type && (
          <span className="muted" style={{ fontSize: "0.82rem" }}>
            Current policy: <strong>{summary.policy_type}</strong>
          </span>
        )}
        {summary.last_report_received_at && (
          <span className="muted" style={{ fontSize: "0.82rem" }}>
            Last report: {new Date(summary.last_report_received_at).toLocaleString()}
          </span>
        )}
      </div>
    </div>
  );
}

function BySenderTable({
  rows,
  isLoading,
  hasActiveFilters,
}: {
  rows: TlsRptSenderSummary[] | undefined;
  isLoading: boolean;
  hasActiveFilters: boolean;
}) {
  return (
    <div className="card">
      {isLoading && <p className="muted">Loading…</p>}
      {!isLoading && (rows ?? []).length === 0 && (
        <p className="empty-state">
          {hasActiveFilters ? "No TLS-RPT reports match these filters." : "No TLS-RPT reports received yet for this domain."}
        </p>
      )}
      {!isLoading && (rows ?? []).length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Reporting org</th>
                <th>Successful</th>
                <th>Failed</th>
                <th>Failure reasons</th>
              </tr>
            </thead>
            <tbody>
              {rows!.map((s) => (
                <tr key={s.org_name}>
                  <td>{s.org_name}</td>
                  <td className="num">{s.successful_session_count.toLocaleString()}</td>
                  <td className="num">
                    {s.failed_session_count > 0 ? (
                      <span className="badge badge--critical">{s.failed_session_count.toLocaleString()}</span>
                    ) : (
                      <span className="badge badge--good">0</span>
                    )}
                  </td>
                  <td>
                    {s.failure_reasons.length === 0 ? (
                      <span className="muted">—</span>
                    ) : (
                      <div className="chip-row">
                        {s.failure_reasons.map((r) => (
                          <span key={r.result_type} className="badge badge--neutral">
                            {r.result_type} ×{r.count}
                          </span>
                        ))}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
