import { LogOut } from "lucide-react";
import { useAuth } from "../auth/AuthContext";
import { useLeaveCustomer } from "../hooks/useMsp";

export default function VisitBanner() {
  const { user } = useAuth();
  const leave = useLeaveCustomer();
  if (!user?.visiting) return null;
  return (
    <div className="alert alert--warning visit-banner" role="status">
      <span>
        Viewing <strong>{user.visiting.name}</strong> as {user.display_name || user.email} (MSP)
        {user.visiting.role === "viewer" && ", read-only"}
      </span>
      <button type="button" className="btn btn--secondary btn--sm" onClick={() => leave.mutate()} disabled={leave.isPending}>
        <LogOut />
        Leave
      </button>
      {leave.isError && <span>Leaving failed. Try again.</span>}
    </div>
  );
}
