import type { CSSProperties } from "react";
import { useDomainUsage } from "../../hooks/useDomains";

// "37 of 250 domains, 3 of 25 waiting for verification."
export default function DomainUsageNote({ style }: { style?: CSSProperties }) {
  const { data } = useDomainUsage();
  if (!data) return null;
  return (
    <p className="muted" style={{ fontSize: "0.82rem", margin: 0, ...style }}>
      {data.domains} of {data.max_domains} domains, {data.pending} of {data.max_pending} waiting for verification.
      {data.verification_off_until && (
        <> DNS verification is off until {new Date(data.verification_off_until).toLocaleString()}: domains work right away.</>
      )}
    </p>
  );
}
