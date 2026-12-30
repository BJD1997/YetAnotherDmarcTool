import { useEffect, useState, type ReactNode } from "react";
import { Link, Navigate, useLocation } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { LayoutDashboard, Globe, Users, Building2, Handshake, LogOut, Menu, X, Settings } from "lucide-react";
import { api } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { useCurrentOrganization } from "../hooks/useOrganization";
import { useHealth } from "../hooks/useOverviewResources";
import { useOnboardingStatus } from "../hooks/useOnboarding";
import AskAiInvite from "./AskAiInvite";
import NotificationsBell from "./NotificationsBell";
import ThemeToggle from "./ThemeToggle";
import Tour, { tourSeen } from "./Tour";
import UpdatedBanner from "./UpdatedBanner";
import VisitBanner from "./VisitBanner";

export default function Shell({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  const location = useLocation();
  const queryClient = useQueryClient();
  const [mobileOpen, setMobileOpen] = useState(false);
  const { data: org } = useCurrentOrganization({ enabled: !!user });

  // Same population that can see /admin — a plain org user would just get
  // a 401 from admin-only routes, so links into that area are gated on the
  // same condition rather than being shown and failing.
  const canSeeAdmin = !!(org?.is_operator && user?.role === "org_admin");

  // The first org admin finishes setup before the other pages open.
  const { data: onboarding } = useOnboardingStatus();
  const setupFirst = user?.role === "org_admin" && !user.visiting && !!onboarding && !onboarding.wizard_completed;

  // Once per user, after setup and not on top of the wizard's last step.
  const [tourOpen, setTourOpen] = useState(false);
  const tourDue =
    !!user && !user.visiting && !!onboarding && !setupFirst && location.pathname !== "/onboarding" && !tourSeen(user.id);
  useEffect(() => {
    if (tourDue) setTourOpen(true);
  }, [tourDue]);

  // Shown to every user, not just admins — /api/health needs no auth.
  const { data: health } = useHealth();

  async function handleLogout() {
    try {
      await api.post("/auth/logout");
    } finally {
      // A hard navigation (not react-query cache invalidation) so this is
      // deterministic regardless of query-observer timing — logout should
      // never require a second click to actually leave the app.
      queryClient.clear();
      window.location.href = "/login";
    }
  }

  const isActive = (path: string) => (path === "/" ? location.pathname === "/" : location.pathname.startsWith(path));
  const closeMobile = () => setMobileOpen(false);

  if (setupFirst && location.pathname !== "/onboarding") return <Navigate to="/onboarding" replace />;

  return (
    <div className="app-shell">
      <div className="mobile-topbar">
        <button className="icon-btn" onClick={() => setMobileOpen(true)} aria-label="Open menu">
          <Menu />
        </button>
        <span className="sidebar-brand-mark">Y</span>
        <span className="sidebar-brand-text">YetAnotherDmarcTool</span>
        <NotificationsBell align="right" />
      </div>

      <div className={`sidebar-backdrop ${mobileOpen ? "is-open" : ""}`} onClick={closeMobile} />

      <aside className={`sidebar ${mobileOpen ? "is-open" : ""}`}>
        <div className="sidebar-brand" style={{ justifyContent: "space-between" }}>
          <Link to="/" onClick={closeMobile} style={{ display: "flex", alignItems: "center", gap: "0.6rem", color: "inherit" }}>
            <span className="sidebar-brand-mark">Y</span>
            <span className="sidebar-brand-text">YetAnotherDmarcTool</span>
          </Link>
          <NotificationsBell align="left" onNavigate={closeMobile} />
          <button className="icon-btn" onClick={closeMobile} aria-label="Close menu" style={{ display: mobileOpen ? "inline-flex" : "none" }}>
            <X />
          </button>
        </div>
        {org && <div className="sidebar-org">{org.name}</div>}

        <nav className="sidebar-nav">
          {setupFirst ? (
            <Link to="/onboarding" onClick={closeMobile} className="nav-link active">
              <LayoutDashboard />
              Setup
            </Link>
          ) : (
            <>
              <Link to="/" data-tour="overview" onClick={closeMobile} className={`nav-link ${isActive("/") ? "active" : ""}`}>
                <LayoutDashboard />
                Overview
              </Link>
              <Link to="/domains" data-tour="domains" onClick={closeMobile} className={`nav-link ${isActive("/domains") ? "active" : ""}`}>
                <Globe />
                Domains
              </Link>
              <Link to="/team" data-tour="team" onClick={closeMobile} className={`nav-link ${isActive("/team") ? "active" : ""}`}>
                <Users />
                Team
              </Link>
              <Link to="/settings" data-tour="settings" onClick={closeMobile} className={`nav-link ${isActive("/settings") ? "active" : ""}`}>
                <Settings />
                Settings
              </Link>
              {user?.msp_role && !user.visiting && (
                <Link to="/customers" onClick={closeMobile} className={`nav-link ${isActive("/customers") ? "active" : ""}`}>
                  <Handshake />
                  Customers
                </Link>
              )}
            </>
          )}
          {canSeeAdmin && (
            <Link to="/admin" onClick={closeMobile} className={`nav-link ${isActive("/admin") ? "active" : ""}`}>
              <Building2 />
              Manage organizations
            </Link>
          )}
        </nav>

        <div className="sidebar-footer">
          <div className="sidebar-user">
            <span className="sidebar-user-email" title={user?.email}>
              {user?.email}
            </span>
            <div style={{ display: "flex", gap: "0.25rem", flexShrink: 0 }}>
              <ThemeToggle />
              <button className="icon-btn" onClick={handleLogout} title="Sign out" aria-label="Sign out">
                <LogOut />
              </button>
            </div>
          </div>
          <div className="sidebar-legal" style={{ display: "flex", justifyContent: "space-between", gap: "0.5rem" }}>
            <span title="Running version">{health?.version ?? "…"}</span>
            {!setupFirst && (
              <button
                type="button"
                onClick={() => { closeMobile(); setTourOpen(true); }}
                style={{ background: "none", border: "none", padding: 0, color: "inherit", font: "inherit", cursor: "pointer" }}
              >
                Tour
              </button>
            )}
            <a href="https://github.com/BJD1997/YetAnotherDmarcTool" target="_blank" rel="noopener noreferrer">
              GitHub
            </a>
          </div>
        </div>
      </aside>
      <main className="app-main">
        <div className="app-main-inner">
          <VisitBanner />
          <UpdatedBanner />
          {children}
        </div>
      </main>
      <AskAiInvite />
      {tourOpen && user && <Tour userId={user.id} onClose={() => setTourOpen(false)} />}
    </div>
  );
}
