import { useAuth } from "../../auth/AuthContext";
import { useMspAccess, useSetMspAccess } from "../../hooks/useMsp";

export default function MspAccessSection() {
  const { user } = useAuth();
  const { data } = useMspAccess();
  const setAccess = useSetMspAccess();
  if (!data) return null;
  const time = (value: string) => new Date(value).toLocaleString();

  return (
    <div style={{ display: "grid", gap: "0.75rem" }}>
      <label style={{ display: "flex", gap: "0.5rem", alignItems: "center", cursor: "pointer" }}>
        <input
          type="checkbox"
          checked={data.allowed}
          disabled={setAccess.isPending || !!user?.visiting}
          onChange={(e) => setAccess.mutate(e.target.checked)}
        />
        Let our provider open this organization
      </label>
      {setAccess.error && <div className="alert alert--critical" style={{ margin: 0 }}>{setAccess.error.message}</div>}
      {data.visits.length > 0 && (
        <details>
          <summary>Last visits ({data.visits.length})</summary>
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
                {data.visits.map((visit) => (
                  <tr key={visit.id}>
                    <td>
                      {visit.email} <span className="muted">({visit.msp_name})</span>
                    </td>
                    <td>{visit.role}</td>
                    <td className="muted">{visit.ip_address ?? ""}</td>
                    <td className="muted">{time(visit.started_at)}</td>
                    <td className="muted">{visit.ended_at ? time(visit.ended_at) : "now"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </div>
  );
}
