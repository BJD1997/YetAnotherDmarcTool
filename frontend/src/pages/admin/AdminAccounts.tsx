import { useState, type FormEvent } from "react";
import { Plus } from "lucide-react";
import { ApiError } from "../../api/client";
import { useAdminAuth } from "../../auth/AdminAuthContext";
import UnlockSettings from "../../components/admin/UnlockSettings";
import PasskeysSection from "../../components/auth/PasskeysSection";
import CopyValue from "../../components/CopyValue";
import { useChangeAdminPassword } from "../../hooks/useAdmin";
import { useAdminAccountActions, useAdminAccounts, type AdminAccount, type SetupLink } from "../../hooks/useAdminAccounts";

const message = (error: Error, fallback: string) => (error instanceof ApiError ? error.message : fallback);

export default function AdminAccounts() {
  const { admin } = useAdminAuth();
  const { data, isError } = useAdminAccounts();
  return (
    <section>
      <div className="page-header">
        <div>
          <h1>Accounts</h1>
          <p className="page-subtitle">Who can sign in to this admin console.</p>
        </div>
      </div>
      {admin?.auth_type === "local" && (
        <div className="card" style={{ marginBottom: "1rem" }}>
          <h3 className="section-title">Your account</h3>
          <p className="section-hint">{admin.email}</p>
          <div className="field-label" style={{ marginTop: "1rem" }}>Passkeys</div>
          <PasskeysSection realm="/admin" />
          <div className="field-label" style={{ marginTop: "1.25rem" }}>Password</div>
          <ChangePassword />
        </div>
      )}
      {isError && <div className="alert alert--critical">Couldn't load the accounts.</div>}
      {data && (
        <>
          <UnlockSettings state={data} what="the platform admins" />
          <PlatformAdmins accounts={data.accounts} editable={!!data.unlocked_until} />
        </>
      )}
    </section>
  );
}

function PlatformAdmins({ accounts, editable }: { accounts: AdminAccount[]; editable: boolean }) {
  const { add, reset, remove } = useAdminAccountActions();
  const [email, setEmail] = useState("");
  const [asking, setAsking] = useState<{ action: "reset" | "remove"; account: AdminAccount } | null>(null);
  const [link, setLink] = useState<SetupLink | null>(null);
  const error = add.error ?? reset.error ?? remove.error;

  function start() {
    setLink(null);
    for (const action of [add, reset, remove]) action.reset();
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    start();
    add.mutate(email.trim(), { onSuccess: (created) => { setEmail(""); setLink(created); } });
  }

  function confirm() {
    if (!asking) return;
    start();
    setAsking(null);
    if (asking.action === "reset") reset.mutate(asking.account.id, { onSuccess: setLink });
    else remove.mutate(asking.account.id);
  }

  return (
    <div className="card">
      <h3 className="section-title">Platform admins</h3>
      <p className="section-hint">They can manage every organization and this server. Give everyone their own account. Admins of an operator
        organization get in with their own sign-in and aren't listed here.</p>
      <ul style={{ listStyle: "none", padding: 0, margin: "0 0 1rem" }}>
        {accounts.map((account) => (
          <li key={account.id} style={{ padding: "0.6rem 0", borderBottom: "1px solid var(--border)" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.75rem", flexWrap: "wrap" }}>
              <span style={{ overflowWrap: "anywhere" }}>
                {account.email}
                {account.is_you && <span className="badge badge--neutral" style={{ marginLeft: "0.5rem" }}>you</span>}
                {!account.ready && <span className="badge badge--warning" style={{ marginLeft: "0.5rem" }}>not set up yet</span>}
                {account.has_passkey && <span className="badge badge--good" style={{ marginLeft: "0.5rem" }}>passkey</span>}
              </span>
              {!account.is_you && (
                <span className="chip-row">
                  <button className="btn btn--ghost btn--sm" disabled={!editable} aria-label={`New setup link for ${account.email}`} onClick={() => setAsking({ action: "reset", account })}>
                    New setup link
                  </button>
                  <button className="btn btn--ghost btn--sm" disabled={!editable} aria-label={`Remove ${account.email}`} onClick={() => setAsking({ action: "remove", account })}>
                    Remove
                  </button>
                </span>
              )}
            </div>
            {asking?.account.id === account.id && (
              <div className="alert alert--warning" style={{ margin: "0.6rem 0 0" }}>
                {asking.action === "reset"
                  ? "This signs them out and clears their password, authenticator and passkeys. They set everything up again with the new link."
                  : "They're signed out and can't sign in anymore."}
                <div className="chip-row" style={{ marginTop: "0.5rem" }}>
                  <button className="btn btn--danger btn--sm" disabled={!editable} onClick={confirm}>
                    {asking.action === "reset" ? "Clear and make a link" : "Remove account"}
                  </button>
                  <button className="btn btn--ghost btn--sm" onClick={() => setAsking(null)}>Cancel</button>
                </div>
              </div>
            )}
          </li>
        ))}
      </ul>
      <form onSubmit={submit} className="field-row">
        <input
          className="input" type="email" aria-label="Email address of the new admin" placeholder="Email address" value={email}
          onChange={(e) => setEmail(e.target.value)} disabled={!editable} required style={{ flex: "1 1 14rem" }}
        />
        <button className="btn btn--primary" disabled={!editable || add.isPending}><Plus /> Add admin</button>
      </form>
      {link && (
        <div className="alert alert--good" style={{ margin: "0.75rem 0 0" }}>
          Send this link to {link.email}. It works once and isn't shown again:
          <CopyValue value={link.setup_link} />
        </div>
      )}
      {error && <div className="alert alert--critical" role="alert" style={{ margin: "0.75rem 0 0" }}>{message(error, "that didn't work: please try again")}</div>}
    </div>
  );
}

function ChangePassword() {
  const [open, setOpen] = useState(false);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const close = () => { setOpen(false); setCurrent(""); setNext(""); };
  const change = useChangeAdminPassword(close);

  if (!open) {
    return (
      <>
        <button className="btn btn--secondary btn--sm" onClick={() => { change.reset(); setOpen(true); }}>Change password</button>
        {change.isSuccess && <div className="alert alert--good" role="status" style={{ margin: "0.75rem 0 0" }}>Password changed.</div>}
      </>
    );
  }
  return (
    <form className="auth-form" style={{ maxWidth: "24rem" }} onSubmit={(e) => { e.preventDefault(); change.mutate({ current_password: current, new_password: next }); }}>
      <input
        className="input" type="password" autoComplete="current-password" aria-label="Current password" placeholder="Current password"
        value={current} onChange={(e) => setCurrent(e.target.value)} autoFocus required
      />
      <input
        className="input" type="password" autoComplete="new-password" aria-label="New password" placeholder="New password (at least 12 characters)"
        value={next} onChange={(e) => setNext(e.target.value)} minLength={12} required
      />
      {change.error && <div className="alert alert--critical" role="alert" style={{ margin: 0 }}>{message(change.error, "couldn't change the password")}</div>}
      <div className="chip-row">
        <button className="btn btn--primary btn--sm" disabled={change.isPending}>Save</button>
        <button type="button" className="btn btn--ghost btn--sm" onClick={close}>Cancel</button>
      </div>
    </form>
  );
}
