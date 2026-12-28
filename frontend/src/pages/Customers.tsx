import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useMspCustomers, useOpenCustomer } from "../hooks/useMsp";

export default function Customers() {
  const { data: customers, isLoading, error } = useMspCustomers();
  const open = useOpenCustomer();
  const [search, setSearch] = useState("");
  const [params] = useSearchParams();
  const shown = (customers ?? []).filter((c) => c.name.toLowerCase().includes(search.trim().toLowerCase()));
  const problem = open.error ?? error;

  return (
    <section>
      <div className="page-header">
        <div>
          <h1>Customers</h1>
          <p className="page-subtitle">Open a customer to work in their dashboard. They can see who visited and when.</p>
        </div>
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
                      <td>{customer.name}</td>
                      <td style={{ textAlign: "right" }}>
                        {customer.access ? (
                          <button
                            className="btn btn--secondary btn--sm"
                            aria-label={`Open ${customer.name}`}
                            onClick={() => open.mutate(customer.id)}
                            disabled={open.isPending}
                          >
                            Open
                          </button>
                        ) : (
                          <span className="muted" title="They can turn it on under Settings → General.">
                            Access is off
                          </span>
                        )}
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
