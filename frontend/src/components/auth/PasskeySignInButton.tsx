import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Fingerprint } from "lucide-react";
import { api, ApiError } from "../../api/client";
import { browserHasPasskeys, signInWithPasskey, type PasskeyRealm } from "../../api/passkeys";

export default function PasskeySignInButton({ realm, onSignedIn }: { realm: PasskeyRealm; onSignedIn: () => Promise<void> | void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { data: config } = useQuery({
    queryKey: ["auth-config"], queryFn: () => api.get<{ passkeys_enabled?: boolean }>("/auth/config"), staleTime: 60_000,
  });
  if (!config?.passkeys_enabled || !browserHasPasskeys()) return null;

  async function signIn() {
    setBusy(true);
    setError(null);
    try {
      await signInWithPasskey(realm);
      await onSignedIn();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "sign-in failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ marginTop: "0.6rem" }}>
      <button type="button" className="btn btn--secondary" style={{ width: "100%", padding: "0.65rem" }} disabled={busy} onClick={signIn}>
        <Fingerprint size={18} aria-hidden="true" />
        Sign in with a passkey
      </button>
      {error && <div className="alert alert--critical" role="alert" style={{ margin: "0.6rem 0 0" }}>{error}</div>}
    </div>
  );
}
