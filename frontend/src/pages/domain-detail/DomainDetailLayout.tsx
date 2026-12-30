import { useParams, Link, NavLink, Outlet } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import { VerificationBadge } from "../../components/domain/shared";
import { useDomain } from "../../hooks/useDomains";

const TABS: { to: string; label: string; end?: boolean; preview?: boolean }[] = [
  { to: "", label: "Overview", end: true },
  { to: "fixes", label: "Fixes" },
  { to: "protection", label: "Protection", preview: true },
  { to: "dns", label: "DNS checks" },
  { to: "senders", label: "Senders" },
  { to: "inbound", label: "Inbound" },
  { to: "reports", label: "Reports" },
  { to: "tls-reports", label: "TLS reports" },
];

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export default function DomainDetailLayout() {
  const { domainId: param } = useParams<{ domainId: string }>();
  const domainId = param && UUID.test(param) ? param : undefined;

  const { data: domain, isError } = useDomain(domainId);

  if (!domainId || isError) {
    return (
      <section>
        <Link to="/domains" className="back-link">
          <ArrowLeft size={14} />
          Domains
        </Link>
        <p className="muted">Domain not found.</p>
      </section>
    );
  }

  return (
    <section>
      <Link to="/domains" className="back-link">
        <ArrowLeft size={14} />
        Domains
      </Link>
      <div className="page-header">
        <h1 style={{ display: "flex", alignItems: "center", gap: "0.6rem" }}>
          {domain?.name ?? "…"}
          {domain && <VerificationBadge domain={domain} />}
        </h1>
      </div>

      <nav className="detail-tabs">
        {TABS.map((tab) => (
          <NavLink
            key={tab.to}
            to={tab.to || "."}
            end={tab.end}
            className={({ isActive }) => `detail-tab ${isActive ? "active" : ""}`}
          >
            {tab.label}
            {tab.preview && <span className="badge badge--neutral" style={{ marginLeft: "0.4rem" }}>Preview</span>}
          </NavLink>
        ))}
      </nav>

      {domain ? <Outlet context={domain} /> : <p className="muted">Loading…</p>}
    </section>
  );
}
