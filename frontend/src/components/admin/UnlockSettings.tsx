import { useState, type FormEvent } from "react";
import { ApiError } from "../../api/client";
import { useServerSettingsActions, type ServerSettings } from "../../hooks/useServerSettings";

export default function UnlockSettings({ settings }: { settings: ServerSettings }) {
  const { unlock } = useServerSettingsActions();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");

  if (settings.locked) {
    return (
      <div className="alert alert--neutral">
        These settings are read-only here (<code>SERVER_SETTINGS_LOCKED</code>). Change them in the server's environment.
      </div>
    );
  }
  if (settings.unlocked_until) {
    const until = new Date(settings.unlocked_until).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    return <div className="alert alert--good">You can change settings until {until}.</div>;
  }
  if (!settings.can_unlock) {
    return (
      <div className="alert alert--neutral">
        You can look, but not change anything: your account signs in somewhere else, so there's no password to confirm
        here. Sign in with the platform admin account to change settings.
      </div>
    );
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    unlock.mutate({ password, code }, { onSettled: () => { setPassword(""); setCode(""); } });
  }

  return (
    <form className="card" onSubmit={submit} style={{ marginBottom: "1rem" }}>
      <h3 className="section-title">Confirm it's you</h3>
      <p className="section-hint">Changing settings needs your password and a new authenticator code. That lasts 15 minutes.</p>
      <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
        <input
          className="input" type="password" autoComplete="current-password" aria-label="Password" placeholder="Password"
          value={password} onChange={(e) => setPassword(e.target.value)} required style={{ flex: "1 1 12rem" }}
        />
        <input
          className="input" inputMode="numeric" autoComplete="one-time-code" aria-label="Authenticator code" placeholder="Code"
          value={code} onChange={(e) => setCode(e.target.value)} required maxLength={6} style={{ flex: "0 1 8rem" }}
        />
        <button className="btn btn--primary" disabled={unlock.isPending}>Unlock</button>
      </div>
      {unlock.isError && (
        <div className="alert alert--critical" style={{ margin: "0.75rem 0 0" }}>
          {unlock.error instanceof ApiError ? unlock.error.message : "couldn't confirm"}
        </div>
      )}
    </form>
  );
}
