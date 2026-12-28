import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import { useAskAccess, useMspCustomers, useOpenCustomer, type MspCustomer } from "../hooks/useMsp";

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

export default function Customers() {
  const { data: customers, isLoading, error } = useMspCustomers();
  const open = useOpenCustomer();
  const ask = useAskAccess();
  const [asking, setAsking] = useState<string | null>(null);
  const [reason, setReason] = useState("");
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
                    <tr key={customer.id}>
                      <td>
                        {customer.name}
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
