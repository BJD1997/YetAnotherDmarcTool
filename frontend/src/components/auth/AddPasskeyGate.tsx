import type { PasskeyRealm } from "../../api/passkeys";
import { api } from "../../api/client";
import PasskeysSection from "./PasskeysSection";

// Instead of the app, for an account that has to add a passkey first.
export default function AddPasskeyGate({ realm, onAdded }: { realm: PasskeyRealm; onAdded: () => void }) {
  async function signOut() {
    try {
      await api.post(`${realm}/logout`);
    } finally {
      window.location.href = realm === "/admin" ? "/admin/login" : "/login";
    }
  }
  return (
    <main className="auth-page">
      <div className="auth-card">
        <h1 style={{ fontSize: "1.2rem" }}>Add a passkey</h1>
        <p className="section-hint">
          {realm === "/admin" ? "This server" : "Your organization"} asks for a passkey. You then sign in with your
          fingerprint, face or PIN. Keep your recovery codes for when you lose the device.
        </p>
        <PasskeysSection realm={realm} onAdded={onAdded} />
        <button className="btn btn--ghost btn--sm" style={{ marginTop: "1rem" }} onClick={signOut}>Sign out</button>
      </div>
    </main>
  );
}
