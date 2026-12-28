import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "../../api/client";
import { addPasskey, browserHasPasskeys, type PasskeyInfo, type PasskeyList, type PasskeyRealm } from "../../api/passkeys";

type Action = { kind: "add" } | { kind: "remove"; passkey: PasskeyInfo };

export default function PasskeysSection({ realm, onAdded }: { realm: PasskeyRealm; onAdded?: () => void }) {
  const queryClient = useQueryClient();
  const queryKey = ["passkeys", realm];
  const { data } = useQuery({ queryKey, queryFn: () => api.get<PasskeyList>(`${realm}/passkeys`) });
  const [action, setAction] = useState<Action | null>(null);
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function close() {
    setAction(null);
    setPassword("");
    setName("");
    setError(null);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!action) return;
    setBusy(true);
    setError(null);
    try {
      if (action.kind === "add") await addPasskey(realm, password, name);
      else await api.post(`${realm}/passkeys/${encodeURIComponent(action.passkey.id)}/remove`, { current_password: password });
      close();
      await queryClient.invalidateQueries({ queryKey });
      if (action.kind === "add") onAdded?.();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "that didn't work: please try again");
    } finally {
      setBusy(false);
    }
  }

  if (!data) return null;
  if (!data.available) {
    return <p className="section-hint">Passkeys need this server to have an https:// address with a host name.</p>;
  }

  return (
    <div style={{ maxWidth: "32rem" }}>
      {data.passkeys.length > 0 && (
        <ul style={{ listStyle: "none", padding: 0, margin: "0 0 0.75rem" }}>
          {data.passkeys.map((passkey) => (
            <li key={passkey.id} style={{ display: "flex", justifyContent: "space-between", gap: "0.75rem", padding: "0.4rem 0", borderBottom: "1px solid var(--border)" }}>
              <span>
                {passkey.name}
                <span className="section-hint" style={{ display: "block", margin: 0 }}>
                  Added {new Date(passkey.created_at).toLocaleDateString()},{" "}
                  {passkey.last_used_at ? `last used ${new Date(passkey.last_used_at).toLocaleDateString()}` : "not used yet"}
                </span>
              </span>
              <button className="btn btn--ghost btn--sm" aria-label={`Remove ${passkey.name}`} onClick={() => { close(); setAction({ kind: "remove", passkey }); }}>
                Remove
              </button>
            </li>
          ))}
        </ul>
      )}
      {action ? (
        <form onSubmit={submit} className="auth-form" style={{ maxWidth: "24rem" }}>
          {action.kind === "add" ? (
            <input className="input" aria-label="Name" placeholder="Name, for example Work laptop" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
          ) : (
            <p className="section-hint">Remove "{action.passkey.name}"? You can't sign in with it anymore.</p>
          )}
          <input
            className="input" type="password" autoComplete="current-password" aria-label="Current password"
            placeholder="Confirm with your current password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus required
          />
          {error && <div className="alert alert--critical" role="alert" style={{ margin: 0 }}>{error}</div>}
          <div className="chip-row">
            <button type="submit" className={`btn btn--sm ${action.kind === "add" ? "btn--primary" : "btn--danger"}`} disabled={busy}>
              {action.kind === "add" ? "Continue" : "Remove passkey"}
            </button>
            <button type="button" className="btn btn--ghost btn--sm" onClick={close}>Cancel</button>
          </div>
        </form>
      ) : browserHasPasskeys() ? (
        <button className="btn btn--secondary btn--sm" onClick={() => setAction({ kind: "add" })}>Add a passkey</button>
      ) : (
        <p className="section-hint">This browser doesn't support passkeys.</p>
      )}
    </div>
  );
}
