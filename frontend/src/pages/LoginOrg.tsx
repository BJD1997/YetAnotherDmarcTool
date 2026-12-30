import { useEffect, useState } from "react";
import { Navigate, useParams } from "react-router-dom";
import { api } from "../api/client";
import GoTo from "../components/GoTo";
import { useAuth } from "../auth/AuthContext";

// /login/<slug>: that organization's sign-in provider, after one click. The
// click keeps a link from another site from signing you in on its own.
export default function LoginOrg() {
  const { slug = "" } = useParams();
  const { user, isLoading } = useAuth();
  const [url, setUrl] = useState<string | null>(null);
  const [missing, setMissing] = useState(false);

  useEffect(() => {
    api
      .get<{ url: string }>(`/auth/org/${encodeURIComponent(slug)}`)
      .then((result) => setUrl(result.url))
      .catch(() => setMissing(true));
  }, [slug]);

  if (!isLoading && user) return <GoTo path="/" />;
  if (missing) return <Navigate to="/login?error=organization_not_provisioned" replace />;
  return (
    <div style={{ padding: "2rem", textAlign: "center" }}>
      <p className="muted">Continue to your organization's sign-in page.</p>
      <button
        type="button"
        className="btn btn--primary"
        disabled={!url || isLoading}
        onClick={() => url && window.location.assign(url)}
      >
        Continue
      </button>
    </div>
  );
}
