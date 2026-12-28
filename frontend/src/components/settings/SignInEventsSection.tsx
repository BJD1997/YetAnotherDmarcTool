import { useState } from "react";
import { useSignInEvents, type SignInEvent } from "../../hooks/useSignInEvents";
import { LoadMoreButton } from "../shared/LoadMoreButton";
import { DateRangeFilter, EMPTY_DATE_RANGE, setDateRangeParams } from "../shared/DateRangeFilter";

const ACCOUNT_CHANGES: Record<string, string> = {
  password_changed: "Changed their password",
  passkey_added: "Added a passkey",
  passkey_removed: "Removed a passkey",
  admin_added: "Platform admin added",
  admin_reset: "Platform admin sign-in reset",
  admin_removed: "Platform admin removed",
  authenticator_replaced: "Replaced their authenticator",
  password_reset_by_admin: "Password reset",
  mfa_reset_by_admin: "Two-factor authentication reset",
  password_reset_by_platform_admin: "Password reset by platform admin",
  account_removed: "Account removed",
  account_removed_by_platform_admin: "Account removed by platform admin",
  mfa_reset_by_platform_admin: "Two-factor authentication reset by platform admin",
  made_org_admin_by_platform_admin: "Made org admin by platform admin",
  msp_role_engineer: "MSP role set to engineer",
  msp_role_viewer: "MSP role set to viewer",
  msp_role_none: "MSP role removed",
  msp_access_always: "Provider access set to always",
  msp_access_ask: "Provider access set to approve each visit",
  msp_access_on: "Provider access turned on",
  msp_access_off: "Provider access turned off",
};

function reasonText(event: SignInEvent): string {
  if (event.result === "failure") return event.failure_reason ?? "";
  if (event.result !== "account_change") return "";
  const action = ACCOUNT_CHANGES[event.failure_reason ?? ""] ?? event.failure_reason ?? "";
  return event.actor_email ? `${action} (by ${event.actor_email})` : action;
}

const RESULT_BADGE: Record<SignInEvent["result"], { className: string; label: string }> = {
  success: { className: "badge--good", label: "success" },
  failure: { className: "badge--critical", label: "failure" },
  account_change: { className: "badge--neutral", label: "account change" },
};

const METHOD_LABELS: Record<SignInEvent["auth_method"], string> = {
  entra: "Microsoft",
  local: "local",
  google: "Google",
  oidc: "company sign-in",
  platform_admin: "break-glass",
};

// endpoint: an org's own log by default; the admin console passes
// "/admin/sign-in-events" for break-glass sign-ins (one method only, so no
// method filter there).
export default function SignInEventsSection({ endpoint = "/sign-in-events" }: { endpoint?: string }) {
  const [resultFilter, setResultFilter] = useState("");
  const [authMethodFilter, setAuthMethodFilter] = useState("");
  const [dateRange, setDateRange] = useState(EMPTY_DATE_RANGE);
  const showMethodFilter = endpoint === "/sign-in-events";

  // No explicit limit param — the backend's own default (50, see
  // /sign-in-events' `limit: int = Query(50, ...)`) is relied on, matching
  // the other four paginated hooks (DMARC by-day, TLS-RPT, Admin
  // Organizations, Admin Job Runs), none of which set it explicitly either.
  const params = new URLSearchParams();
  if (resultFilter) params.set("result", resultFilter);
  if (authMethodFilter) params.set("auth_method", authMethodFilter);
  setDateRangeParams(params, dateRange);
  const filterQS = params.toString();

  const query = useSignInEvents(filterQS, endpoint);

  const events = query.data?.pages.flatMap((page) => page.events) ?? [];

  return (
    <div>
      <div className="field-row" style={{ justifyContent: "flex-end", marginBottom: "0.6rem" }}>
        <DateRangeFilter value={dateRange} onChange={setDateRange} />
        <select className="input" value={resultFilter} onChange={(e) => setResultFilter(e.target.value)}>
          <option value="">Any result</option>
          <option value="success">Success</option>
          <option value="failure">Failure</option>
          <option value="account_change">Account change</option>
        </select>
        {showMethodFilter && (
          <select className="input" value={authMethodFilter} onChange={(e) => setAuthMethodFilter(e.target.value)}>
            <option value="">Any method</option>
            <option value="entra">Microsoft</option>
            <option value="google">Google</option>
            <option value="oidc">Company sign-in</option>
            <option value="local">Local</option>
          </select>
        )}
      </div>

      {query.isLoading && <p className="muted">Loading…</p>}
      {query.isSuccess && events.length === 0 && <p className="empty-state">No sign-in activity matches these filters.</p>}

      {events.length > 0 && (
        <div className="card" style={{ padding: 0 }}>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Email</th>
                  <th>Method</th>
                  <th>Result</th>
                  <th>Reason</th>
                  <th>IP address</th>
                  <th>User agent</th>
                  <th>When</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
                  <tr key={event.id} style={event.result === "failure" ? { background: "var(--critical-wash)" } : undefined}>
                    <td>{event.email ?? "—"}</td>
                    <td>
                      <span className="badge badge--neutral">{METHOD_LABELS[event.auth_method]}</span>
                    </td>
                    <td>
                      <span className={`badge ${RESULT_BADGE[event.result].className}`}>{RESULT_BADGE[event.result].label}</span>
                    </td>
                    <td className="muted">{reasonText(event)}</td>
                    <td className="muted">{event.ip_address ?? "—"}</td>
                    <td className="muted" style={{ maxWidth: "16rem", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={event.user_agent ?? undefined}>
                      {event.user_agent ?? "—"}
                    </td>
                    <td style={{ whiteSpace: "nowrap" }} className="num">
                      {new Date(event.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <LoadMoreButton
        hasNextPage={query.hasNextPage}
        isFetchingNextPage={query.isFetchingNextPage}
        onClick={() => query.fetchNextPage()}
      />
    </div>
  );
}
