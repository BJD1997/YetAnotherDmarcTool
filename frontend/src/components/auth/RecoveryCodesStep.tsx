import { useEffect, useState } from "react";
import { Copy, Check } from "lucide-react";
import { useClipboardFeedback } from "../../hooks/useClipboardFeedback";

// Shown exactly once, right after TOTP enrollment completes — these codes
// can't be retrieved again afterward (only their hashes are stored).
export default function RecoveryCodesStep({
  codes,
  onContinue,
  continueLabel = "Continue to dashboard",
}: {
  codes: string[];
  onContinue: () => void;
  continueLabel?: string;
}) {
  const { copied, copy } = useClipboardFeedback();
  const [acknowledged, setAcknowledged] = useState(false);

  // The codes are shown once: ask before the page is closed without saving them.
  useEffect(() => {
    if (acknowledged) return;
    const ask = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", ask);
    return () => window.removeEventListener("beforeunload", ask);
  }, [acknowledged]);

  function copyAll() {
    void copy(codes.join("\n"));
  }

  return (
    <div>
      <p className="page-subtitle" style={{ marginBottom: "0.75rem" }}>
        Save these recovery codes somewhere safe — each works once, to sign in if you lose access to your
        authenticator app. They won't be shown again.
      </p>
      <div
        style={{
          fontFamily: "var(--font-mono)",
          fontSize: "0.9rem",
          background: "var(--plane)",
          border: "1px solid var(--border)",
          borderRadius: "var(--radius-sm)",
          padding: "0.75rem 1rem",
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: "0.4rem",
          marginBottom: "0.75rem",
        }}
      >
        {codes.map((c) => (
          <span key={c}>{c}</span>
        ))}
      </div>
      <button className="btn btn--ghost btn--sm" onClick={copyAll} style={{ marginBottom: "1rem" }}>
        {copied ? <Check /> : <Copy />}
        {copied ? "Copied" : "Copy all"}
      </button>
      <label className="chip-row" style={{ fontSize: "0.85rem", marginBottom: "1rem" }}>
        <input type="checkbox" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
        I've saved these codes
      </label>
      <button className="btn btn--primary" disabled={!acknowledged} onClick={onContinue} style={{ width: "100%", padding: "0.65rem" }}>
        {continueLabel}
      </button>
    </div>
  );
}
