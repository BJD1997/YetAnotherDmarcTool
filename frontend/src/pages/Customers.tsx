import { Fragment, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import { useAskAccess, useMspCustomers, useOpenCustomer, useSetVerification, type MspCustomer } from "../hooks/useMsp";

function CustomerAction({ customer, busy, onOpen, onAsk }: {
  customer: MspCustomer;
  busy: boolean;
  onOpen: () => void;
  onAsk: () => void;
}) {
  if (customer.access === "off") {
    return <span className="muted" title="They can change it under Settings → Provider access.">Access is off</span>;
  }
  if (customer.access === "ask" && customer.request === "waiting") return <span className="muted">Waiting for approval</span>;
  if (customer.access === "ask" && customer.request !== "approved") {
    return (
      <>
        {customer.request === "refused" && <span className="muted">Refused </span>}
        <button className="btn btn--secondary btn--sm" aria-label={`Ask ${customer.name} for access`} onClick={onAsk} disabled={busy}>
          Ask for access
        </button>
      </>
    );
  }
  return (
    <button className="btn btn--secondary btn--sm" aria-label={`Open ${customer.name}`} onClick={onOpen} disabled={busy}>
      Open
    </button>
  );
}

function VerificationForm({ customer, onDone }: { customer: MspCustomer; onDone: () => void }) {
  const [days, setDays] = useState(7);
  const set = useSetVerification();
  const save = (value: number | null) => set.mutate({ id: customer.id, days: value }, { onSuccess: onDone });
  return (
    <div className="table-note table-note--card">
      <p className="muted" style={{ margin: "0 0 0.5rem" }}>
        Domains work without the DNS record, also the ones waiting now. They stay marked "added without verification"
        until the record is found, and don't count for signing in. The customer sees this in their log.
      </p>
      {set.error && <div className="alert alert--critical">{set.error.message}</div>}
      <div className="field-row">
        <select className="input" aria-label="Turn off for" value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {[1, 7, 14, 30].map((n) => <option key={n} value={n}>{n === 1 ? "1 day" : `${n} days`}</option>)}
        </select>
        <button className="btn btn--primary btn--sm" disabled={set.isPending} onClick={() => save(days)}>
          {customer.verification_off_until ? "Change end date" : "Turn off"}
        </button>
        {customer.verification_off_until && (
          <button className="btn btn--secondary btn--sm" disabled={set.isPending} onClick={() => save(null)}>Turn back on now</button>
        )}
        <button className="btn btn--ghost btn--sm" onClick={onDone}>Cancel</button>
      </div>
    </div>
  );
}

export default function Customers() {
  const { data: customers, isLoading, error } = useMspCustomers();
  const open = useOpenCustomer();
  const ask = useAskAccess();
  const [asking, setAsking] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [verifying, setVerifying] = useState<string | null>(null);
  const { user } = useAuth();
  const [search, setSearch] = useState("");
  const [params] = useSearchParams();
  const shown = (customers ?? []).filter((c) => c.name.toLowerCase().includes(search.trim().toLowerCase()));
  const problem = open.error ?? ask.error ?? error;

  return (
    <section>
      <div className="page-header">
        <div>
          <h1>Customers</h1>
          <p className="page-subtitle">Open a customer to work in their dashboard. They see who visited and what was done.</p>
        </div>
        {user?.msp_role === "admin" && <Link className="btn btn--secondary btn--sm" to="/customers/activity">Activity</Link>}
      </div>
      {params.has("ended") && <div className="alert alert--warning">Your visit has ended.</div>}
      {problem && <div className="alert alert--critical">{problem.message}</div>}
      {isLoading && <p className="muted">Loading…</p>}
      {customers && (
        <div className="card">
          <input
            className="input"
            type="search"
            aria-label="Search customers"
            placeholder="Search customers"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ marginBottom: "0.75rem" }}
          />
          {shown.length === 0 ? (
            <p className="muted">{customers.length ? "No customer matches." : "No customers yet. Add them under Manage organizations."}</p>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <tbody>
                  {shown.map((customer) => (
                    <Fragment key={customer.id}>
                      <tr>
                        <td>
                          {customer.name}{" "}
                          {customer.verification_off_until && (
                            <span className="badge badge--warning" style={{ whiteSpace: "normal" }}>
                              DNS verification off until {new Date(customer.verification_off_until).toLocaleDateString()}
                            </span>
                          )}
                          {asking === customer.id && (
                            <form
                              className="field-row"
                              style={{ marginTop: "0.5rem" }}
                              onSubmit={(e) => {
                                e.preventDefault();
                                ask.mutate({ id: customer.id, reason }, { onSuccess: () => setAsking(null) });
                              }}
                            >
                              <input
                                className="input" aria-label="Reason" placeholder="Why do you need access?" autoFocus required
                                minLength={3} maxLength={300} value={reason} onChange={(e) => setReason(e.target.value)}
                              />
                              <button className="btn btn--primary btn--sm" disabled={ask.isPending}>Send</button>
                              <button type="button" className="btn btn--ghost btn--sm" onClick={() => setAsking(null)}>Cancel</button>
                            </form>
                          )}
                        </td>
                        <td style={{ textAlign: "right" }}>
                          {user?.msp_role === "admin" && customer.access !== "off" && (
                            <button
                              className="btn btn--ghost btn--sm" aria-label={`DNS verification for ${customer.name}`}
                              onClick={() => setVerifying(verifying === customer.id ? null : customer.id)}
                            >
                              DNS verification
                            </button>
                          )}
                          <CustomerAction
                            customer={customer}
                            busy={open.isPending || ask.isPending}
                            onOpen={() => open.mutate(customer.id)}
                            onAsk={() => {
                              setAsking(customer.id);
                              setReason("");
                            }}
                          />
                        </td>
                      </tr>
                      {verifying === customer.id && (
                        <tr>
                          <td colSpan={2}>
                            <VerificationForm customer={customer} onDone={() => setVerifying(null)} />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
