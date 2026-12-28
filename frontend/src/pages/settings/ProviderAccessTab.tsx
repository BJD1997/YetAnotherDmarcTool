import { useAuth } from "../../auth/AuthContext";
import MspLog from "../../components/settings/MspLog";
import { useDecideRequest, useMspAccess, useSetMspAccess, type MspAccess } from "../../hooks/useMsp";

const CHOICES: { key: MspAccess; label: string; description: string }[] = [
  { key: "always", label: "Always", description: "They can open your organization whenever they need to." },
  {
    key: "ask",
    label: "Approve each visit",
    description: "They ask first and say why. Your approval is good for one visit, started within 24 hours.",
  },
  { key: "off", label: "Not at all", description: "Nobody gets in. Visits that are running end right away." },
];

export default function ProviderAccessTab() {
  const { user } = useAuth();
  const { data, error } = useMspAccess();
  const setAccess = useSetMspAccess();
  const decide = useDecideRequest();
  const readOnly = !!user?.visiting;
  const problem = error ?? setAccess.error ?? decide.error;
  const time = (value: string) => new Date(value).toLocaleString();

  return (
    <section>
      <h3 className="section-title">Provider access</h3>
      <p className="section-hint">
        Staff of the company that runs this for you can open your organization to help. They can't change who signs in or
        this setting. A visit lasts eight hours at most.
      </p>
      {problem && <div className="alert alert--critical">{problem.message}</div>}
      {data?.requests.map((request) => (
        <div key={request.id} className="card" role="group" aria-label={`Request by ${request.email}`}>
          <p style={{ marginTop: 0 }}>
            <strong>{request.email}</strong> of {request.msp_name} asks to open your organization{" "}
            <span className="muted">({time(request.created_at)})</span>
          </p>
          <p style={{ overflowWrap: "anywhere" }}>{request.reason}</p>
          {!readOnly && (
            <div className="field-row">
              <button className="btn btn--primary btn--sm" disabled={decide.isPending} onClick={() => decide.mutate({ id: request.id, approve: true })}>
                Approve
              </button>
              <button className="btn btn--secondary btn--sm" disabled={decide.isPending} onClick={() => decide.mutate({ id: request.id, approve: false })}>
                Refuse
              </button>
            </div>
          )}
        </div>
      ))}
      {data && (
        <div className="card" role="radiogroup" aria-label="Provider access">
          {CHOICES.map((choice) => (
            <label key={choice.key} style={{ display: "flex", gap: "0.6rem", alignItems: "flex-start", padding: "0.35rem 0", cursor: "pointer" }}>
              <input
                type="radio"
                name="provider-access"
                checked={data.access === choice.key}
                disabled={readOnly || setAccess.isPending}
                onChange={() => setAccess.mutate(choice.key)}
              />
              <span>
                {choice.label}
                <span className="muted" style={{ display: "block" }}>{choice.description}</span>
              </span>
            </label>
          ))}
        </div>
      )}
      {data?.verification_off_until && (
        <div className="alert alert--neutral">
          Your provider turned off DNS verification until {time(data.verification_off_until)}. Domains added until then
          are marked "added without verification". Choosing "Not at all" turns verification back on.
        </div>
      )}
      {!!data?.visits.length && (
        <>
          <hr className="divider" />
          <h3 className="section-title">Last visits</h3>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Who</th>
                  <th>Role</th>
                  <th>IP address</th>
                  <th>From</th>
                  <th>Until</th>
                </tr>
              </thead>
              <tbody>
                {data.visits.slice(0, 10).map((visit) => (
                  <tr key={visit.id}>
                    <td>{visit.email} <span className="muted">({visit.msp_name})</span></td>
                    <td>{visit.role}</td>
                    <td className="muted">{visit.ip_address ?? ""}</td>
                    <td className="muted">{time(visit.started_at)}</td>
                    <td className="muted">{visit.ended_at ? time(visit.ended_at) : "now"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      <hr className="divider" />
      <h3 className="section-title">What they did</h3>
      <p className="section-hint">Everything your provider viewed or changed here. Kept for a year.</p>
      <MspLog endpoint="/msp/access/log" />
    </section>
  );
}
