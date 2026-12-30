import { useEffect, useState, type FormEvent } from "react";
import { Fingerprint } from "lucide-react";
import { ApiError } from "../../api/client";
import { browserHasPasskeys } from "../../api/passkeys";
import { useUnlock, type UnlockState } from "../../hooks/useUnlock";

export default function UnlockSettings({ state, what = "settings" }: { state: UnlockState; what?: string }) {
  const { withPassword, withPasskey, end, refresh } = useUnlock();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const until = state.unlocked_until;

  // Shows the form again when the time is up.
  useEffect(() => {
    if (!until) return;
    const left = new Date(until).getTime() - Date.now();
    const timer = setTimeout(refresh, Math.min(Math.max(left, 0) + 1000, 2 ** 31 - 1));
    return () => clearTimeout(timer);
  }, [until, refresh]);

  if (until) {
    return (
      <div className="alert alert--good" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.75rem", flexWrap: "wrap" }}>
        <span>
          You can change {what} until {new Date(until).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}.
          Every change gives you 15 minutes again, up to an hour.
        </span>
        <button className="btn btn--secondary btn--sm" disabled={end.isPending} onClick={() => end.mutate()}>Lock now</button>
      </div>
    );
  }

  const passkey = state.unlock_with.passkey && browserHasPasskeys();
  if (!passkey && !state.unlock_with.password) {
    return (
      <div className="alert alert--neutral">
        {state.unlock_with.passkey
          ? "Changing anything needs your passkey, and this browser doesn't support passkeys."
          : "You can look, but not change anything: your account signs in somewhere else, so there's nothing to confirm it with here. Sign in with a platform admin account to change this."}
      </div>
    );
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    withPasskey.reset();
    withPassword.mutate({ password, code }, { onSettled: () => { setPassword(""); setCode(""); } });
  }

  const error = withPasskey.error ?? withPassword.error;
  return (
    <form className="card" onSubmit={submit} style={{ marginBottom: "1rem" }}>
      <h3 className="section-title">Confirm it's you</h3>
      <p className="section-hint">
        Changing {what} needs {passkey ? "your passkey" : "your password and a new authenticator code"}
        {passkey && state.unlock_with.password && ", or your password and a new authenticator code"}. You then have 15
        minutes, and 15 again after every change.
      </p>
      {passkey && (
        <button
          type="button" className="btn btn--primary" disabled={withPasskey.isPending}
          onClick={() => { withPassword.reset(); withPasskey.mutate(); }}
        >
          <Fingerprint size={18} aria-hidden="true" /> Confirm with passkey
        </button>
      )}
      {state.unlock_with.password && (
        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginTop: passkey ? "0.75rem" : 0 }}>
          <input
            className="input" type="password" autoComplete="current-password" aria-label="Password" placeholder="Password"
            value={password} onChange={(e) => setPassword(e.target.value)} required style={{ flex: "1 1 12rem" }}
          />
          <input
            className="input" inputMode="numeric" autoComplete="one-time-code" aria-label="Authenticator code" placeholder="Code"
            value={code} onChange={(e) => setCode(e.target.value)} required maxLength={6} style={{ flex: "0 1 8rem" }}
          />
          <button className={`btn ${passkey ? "btn--secondary" : "btn--primary"}`} disabled={withPassword.isPending}>Unlock</button>
        </div>
      )}
      {error && (
        <div className="alert alert--critical" role="alert" style={{ margin: "0.75rem 0 0" }}>
          {error instanceof ApiError ? error.message : "couldn't confirm"}
        </div>
      )}
    </form>
  );
}
