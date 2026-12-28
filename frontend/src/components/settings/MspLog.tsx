import { useState } from "react";
import { Download } from "lucide-react";
import { useMspEvents, type MspCustomer, type MspEvent } from "../../hooks/useMsp";
import { DateRangeFilter, EMPTY_DATE_RANGE, setDateRangeParams } from "../shared/DateRangeFilter";
import { LoadMoreButton } from "../shared/LoadMoreButton";

const KINDS: Record<MspEvent["kind"], string> = { access: "Access", view: "Viewed", change: "Changed" };
const RESULTS: Record<MspEvent["result"], { badge: string; label: string }> = {
  ok: { badge: "badge--good", label: "done" },
  refused: { badge: "badge--critical", label: "refused" },
  failed: { badge: "badge--warning", label: "failed" },
  started: { badge: "badge--warning", label: "not finished" },
};

// customers: only for the MSP's own log, which covers all of them.
export default function MspLog({ endpoint, customers }: { endpoint: string; customers?: MspCustomer[] }) {
  const [filters, setFilters] = useState({ user: "", organization_id: "", kind: "", result: "" });
  const [dates, setDates] = useState(EMPTY_DATE_RANGE);
  const set = (key: keyof typeof filters) => (e: { target: { value: string } }) => setFilters({ ...filters, [key]: e.target.value });

  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) if (value.trim()) params.set(key, value.trim());
  setDateRangeParams(params, dates);
  const query = useMspEvents(endpoint, params.toString());
  const events = query.data?.pages.flatMap((page) => page.events) ?? [];

  return (
    <div>
      <div className="field-row" style={{ marginBottom: "0.6rem", flexWrap: "wrap" }}>
        <DateRangeFilter value={dates} onChange={setDates} />
        <input className="input" type="search" aria-label="Person" placeholder="Email address" value={filters.user} onChange={set("user")} />
        {customers && (
          <select className="input" aria-label="Customer" value={filters.organization_id} onChange={set("organization_id")}>
            <option value="">All customers</option>
            {customers.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select>
        )}
        <select className="input" aria-label="Type" value={filters.kind} onChange={set("kind")}>
          <option value="">Everything</option>
          {Object.entries(KINDS).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
        </select>
        <select className="input" aria-label="Result" value={filters.result} onChange={set("result")}>
          <option value="">Any result</option>
          {Object.entries(RESULTS).map(([key, { label }]) => <option key={key} value={key}>{label}</option>)}
        </select>
        <a className="btn btn--secondary btn--sm" href={`/api${endpoint}/export?${params.toString()}`} download>
          <Download />
          Download CSV
        </a>
      </div>
      {query.error && <div className="alert alert--critical">{query.error.message}</div>}
      {query.isLoading && <p className="muted">Loading…</p>}
      {query.isSuccess && events.length === 0 && <p className="empty-state">Nothing in the log for these filters.</p>}
      {events.length > 0 && (
        <div className="card" style={{ padding: 0 }}>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>When</th>
                  {customers && <th>Customer</th>}
                  <th>Who</th>
                  <th>What</th>
                  <th>Result</th>
                  <th>IP address</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
                  <tr key={event.id}>
                    <td className="num" style={{ whiteSpace: "nowrap" }}>{new Date(event.created_at).toLocaleString()}</td>
                    {customers && <td>{event.customer}</td>}
                    <td>{event.email}</td>
                    <td>
                      {event.kind === "view" && <span className="muted">Viewed: </span>}
                      {event.action}
                      {event.subject && <strong> {event.subject}</strong>}
                      {event.details && <div className="muted">{event.details}</div>}
                    </td>
                    <td><span className={`badge ${RESULTS[event.result].badge}`}>{RESULTS[event.result].label}</span></td>
                    <td className="muted">{event.ip_address ?? ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      <LoadMoreButton hasNextPage={query.hasNextPage} isFetchingNextPage={query.isFetchingNextPage} onClick={() => query.fetchNextPage()} />
    </div>
  );
}
