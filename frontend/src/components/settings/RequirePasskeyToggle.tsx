import { useState } from "react";

import { ApiError } from "../../api/client";
import type { Organization } from "../../api/types";
import { useUpdateOrganization } from "../../hooks/useOrganization";

export default function RequirePasskeyToggle({ org }: { org: Organization }) {
  const [error, setError] = useState<string | null>(null);
  const setEnabled = useUpdateOrganization(
    () => setError(null),
    (err) => setError(err instanceof ApiError ? err.message : "failed to save"),
  );
  return (
    <div style={{ display: "grid", gap: "0.5rem" }}>
      <label style={{ display: "flex", gap: "0.5rem", alignItems: "center", cursor: "pointer" }}>
        <input
          type="checkbox"
          checked={org.require_passkey === true}
          disabled={setEnabled.isPending}
          onChange={(e) => setEnabled.mutate({ name: org.name, require_passkey: e.target.checked })}
        />
        Require a passkey
      </label>
      {error && <div className="alert alert--critical" style={{ margin: 0 }}>{error}</div>}
    </div>
  );
}

