import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";

import { ApiError } from "../../api/client";
import type { MinMessages } from "../../api/policyBuilder";
import { MIN_MESSAGES_CHOICES, type MinMessagesToEnforce } from "../../api/types";
import { useUpdateDomain } from "../../hooks/useDomains";
import { queryKeys } from "../../hooks/queryKeys";

/** Messages this domain needs before a stricter policy is recommended. */
export default function MinMessagesOverride({ domainId, minMessages }: { domainId: string; minMessages: MinMessages }) {
  const [error, setError] = useState<string | null>(null);
  const queryClient = useQueryClient();
  const save = useUpdateDomain(
    domainId,
    () => {
      setError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.policyBuilder(domainId) });
    },
    (err) => setError(err instanceof ApiError ? err.message : "failed to save"),
  );

  return (
    <div style={{ marginTop: "0.6rem", display: "flex", flexWrap: "wrap", alignItems: "center", gap: "0.5rem", fontSize: "0.85rem" }}>
      <label htmlFor="min-messages">Messages needed</label>
      <select
        id="min-messages"
        className="input"
        style={{ width: "auto" }}
        value={minMessages.domain_override ?? ""}
        disabled={save.isPending}
        onChange={(e) =>
          save.mutate({ min_messages_to_enforce: e.target.value ? (Number(e.target.value) as MinMessagesToEnforce) : null })
        }
      >
        <option value="">Organization default ({minMessages.organization_default})</option>
        {MIN_MESSAGES_CHOICES.map((n) => (
          <option key={n} value={n}>
            {n} for this domain
          </option>
        ))}
      </select>
      {error && <div className="alert alert--critical" style={{ margin: 0 }}>{error}</div>}
    </div>
  );
}
