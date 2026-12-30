import { useParams, Link, Outlet, useLocation } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import { VerificationBadge } from "../../components/domain/shared";
import { useDomain } from "../../hooks/useDomains";

// A tab can hold more than one page; `pages[0]` is the one the tab opens.
const TABS: { label: string; preview?: boolean; pages: { to: string; label: string }[] }[] = [
  { label: "Overview", pages: [{ to: "", label: "Summary" }, { to: "fixes", label: "Fixes" }] },
  { label: "Protection", preview: true, pages: [{ to: "protection", label: "Protection" }] },
  { label: "Senders", pages: [{ to: "senders", label: "Senders" }] },
  { label: "DNS", pages: [{ to: "dns", label: "Checks" }, { to: "inbound", label: "Inbound" }] },
  { label: "Reports", pages: [{ to: "reports", label: "DMARC" }, { to: "tls-reports", label: "TLS" }] },
];

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export default function DomainDetailLayout() {
  const { domainId: param } = useParams<{ domainId: string }>();
  const domainId = param && UUID.test(param) ? param : undefined;

  const { data: domain, isError } = useDomain(domainId);

  // The part of the address after the domain: "" for its first page.
  const page = useLocation().pathname.split("/")[3] ?? "";
  const current = TABS.find((tab) => tab.pages.some((p) => p.to === page)) ?? TABS[0];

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
          {domain && (domain.verification_status !== "verified" || domain.added_without_verification) && <VerificationBadge domain={domain} />}
        </h1>
      </div>

      <nav className="detail-tabs" aria-label="Domain">
        {TABS.map((tab) => (
          <Link
            key={tab.label}
            to={tab.pages[0].to || "."}
            aria-current={tab === current ? "page" : undefined}
            className={`detail-tab ${tab === current ? "active" : ""}`}
          >
            {tab.label}
            {tab.preview && <span className="badge badge--neutral" style={{ marginLeft: "0.4rem" }}>Preview</span>}
          </Link>
        ))}
      </nav>
      {current.pages.length > 1 && (
        <nav className="detail-subtabs" aria-label={current.label}>
          {current.pages.map((p) => (
            <Link key={p.to} to={p.to || "."} aria-current={p.to === page ? "page" : undefined} className={p.to === page ? "active" : ""}>
              {p.label}
            </Link>
          ))}
        </nav>
      )}

      {domain ? <Outlet context={domain} /> : <p className="muted">Loading…</p>}
    </section>
  );
}
