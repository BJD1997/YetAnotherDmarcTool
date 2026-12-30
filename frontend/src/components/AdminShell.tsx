import { useState, type ReactNode } from "react";
import { Link, useLocation } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { Building2, Download, KeyRound, ListChecks, LogOut, Menu, Settings, UserCog, X, ArrowLeft } from "lucide-react";
import { api } from "../api/client";
import { useAdminAuth } from "../auth/AdminAuthContext";
import ThemeToggle from "./ThemeToggle";
import { useAdminUpdates } from "../hooks/useAdmin";
import { useHealth } from "../hooks/useOverviewResources";
import { hasUnseenChanges, needsSetup, useServerSettings } from "../hooks/useServerSettings";
import UpdatedBanner from "./UpdatedBanner";

export default function AdminShell({ children }: { children: ReactNode }) {
  const { admin } = useAdminAuth();
  const location = useLocation();
  const queryClient = useQueryClient();
  const [mobileOpen, setMobileOpen] = useState(false);

  const { data: updateStatus } = useAdminUpdates({ staleTime: 5 * 60 * 1000 });

  const { data: serverSettings } = useServerSettings();

  // Same public, unauthenticated /api/health source as the main Shell's
  // sidebar footer — shown here too since this is a different component,
  // not covered by that one.
  const { data: health } = useHealth();

  async function handleLogout() {
    // Only a "local" session has anything for /admin/logout to revoke — an
    // operator_org admin is really just using their normal dashboard login,
    // signing out of that belongs in the main Shell instead.
    if (admin?.auth_type !== "local") return;
    try {
      await api.post("/admin/logout");
    } finally {
      // Hard redirect, not react-query cache invalidation — see Shell.tsx's
      // handleLogout for why (same bug, same fix, applies here too).
      queryClient.clear();
      window.location.href = "/admin/login";
    }
  }

  async function handleSwitch() {
    // Forget the choice, then reload: /admin/me answers 409 and
    // RequireAdminAuth shows the "which sign-in?" screen. A hard reload (as
    // in handleLogout) rather than clearing the query cache and refetching —
    // clearing removes the very query a refetch would re-run, so nothing
    // happened.
    await api.post("/admin/session-choice", { choice: null });
    window.location.href = "/admin";
  }

  const isActive = (path: string) => (path === "/admin" ? location.pathname === "/admin" : location.pathname.startsWith(path));
  const closeMobile = () => setMobileOpen(false);

  return (
    <div className="app-shell">
      <div className="mobile-topbar">
        <button className="icon-btn" onClick={() => setMobileOpen(true)} aria-label="Open menu">
          <Menu />
        </button>
        <span className="sidebar-brand-mark">Y</span>
        <span className="sidebar-brand-text">YetAnotherDmarcTool admin</span>
      </div>

      <div className={`sidebar-backdrop ${mobileOpen ? "is-open" : ""}`} onClick={closeMobile} />

      <aside className={`sidebar ${mobileOpen ? "is-open" : ""}`}>
        <div className="sidebar-brand" style={{ justifyContent: "space-between" }}>
          <Link to="/admin" onClick={closeMobile} style={{ display: "flex", alignItems: "center", gap: "0.6rem", color: "inherit" }}>
            <span className="sidebar-brand-mark">Y</span>
            <span className="sidebar-brand-text">YetAnotherDmarcTool</span>
          </Link>
          <button className="icon-btn" onClick={closeMobile} aria-label="Close menu" style={{ display: mobileOpen ? "inline-flex" : "none" }}>
            <X />
          </button>
        </div>
        <div className="sidebar-org">Platform admin</div>

        <nav className="sidebar-nav">
          <Link to="/admin" onClick={closeMobile} className={`nav-link ${isActive("/admin") ? "active" : ""}`}>
            <Building2 />
            Organizations
          </Link>
          <Link to="/admin/job-runs" onClick={closeMobile} className={`nav-link ${isActive("/admin/job-runs") ? "active" : ""}`}>
            <ListChecks />
            Job runs
          </Link>
          <Link to="/admin/sign-ins" onClick={closeMobile} className={`nav-link ${isActive("/admin/sign-ins") ? "active" : ""}`}>
            <KeyRound />
            Sign-ins
          </Link>
          <Link to="/admin/accounts" onClick={closeMobile} className={`nav-link ${isActive("/admin/accounts") ? "active" : ""}`}>
            <UserCog />
            Accounts
          </Link>
          <Link to="/admin/settings" onClick={closeMobile} className={`nav-link ${isActive("/admin/settings") ? "active" : ""}`}>
            <Settings />
            Server settings
            {hasUnseenChanges(serverSettings) && !isActive("/admin/settings") && (
              <span
                className="badge badge--warning" style={{ marginLeft: "0.4rem" }}
                title={`Last changed by ${serverSettings?.changes[0]?.actor_email}`}
              >
                changed
              </span>
            )}
          </Link>
          <Link to="/admin/updates" onClick={closeMobile} className={`nav-link ${isActive("/admin/updates") ? "active" : ""}`}>
            <Download />
            Updates
            {updateStatus?.update_available && (
              <span className="badge badge--good" style={{ marginLeft: "0.4rem" }} title={`Update available: ${updateStatus.latest_version}`}>
                new
              </span>
            )}
          </Link>
          {admin?.auth_type === "operator_org" && (
            <Link to="/" onClick={closeMobile} className="nav-link">
              <ArrowLeft />
              Back to dashboard
            </Link>
          )}
        </nav>

        <div className="sidebar-footer">
          <div className="sidebar-user">
            <div className="sidebar-user-identity">
              <span className="sidebar-user-email" title={admin?.email}>
                {admin?.email}
              </span>
              {admin && (
                // The break-glass login and an operator org's own sign-in
                // can use the same email, so always say which one this is.
                <span className="sidebar-user-method">
                  {admin.auth_type === "local" ? "Platform admin account" : "Your organization's sign-in"}
                  {admin.can_switch && (
                    <>
                      {" · "}
                      <button type="button" className="link-button" onClick={handleSwitch}>
                        Switch
                      </button>
                    </>
                  )}
                </span>
              )}
            </div>
            <div style={{ display: "flex", gap: "0.25rem", flexShrink: 0 }}>
              <ThemeToggle />
              {admin?.auth_type === "local" && (
                <button className="icon-btn" onClick={handleLogout} title="Sign out" aria-label="Sign out">
                  <LogOut />
                </button>
              )}
            </div>
          </div>
          <div className="sidebar-legal" style={{ display: "flex", justifyContent: "space-between", gap: "0.5rem" }}>
            <span title="Running version">{health?.version ?? "…"}</span>
            <a href="https://github.com/BJD1997/YetAnotherDmarcTool" target="_blank" rel="noopener noreferrer">
              GitHub
            </a>
          </div>
        </div>
      </aside>
      <main className="app-main">
        <div className="app-main-inner">
          <UpdatedBanner />
          {needsSetup(serverSettings) && !isActive("/admin/setup") && (
            <div className="alert alert--warning">
              This server can't receive reports yet. <Link to="/admin/setup">Set it up</Link>
            </div>
          )}
          {children}
        </div>
      </main>
    </div>
  );
}
