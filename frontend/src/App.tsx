import { Route, Routes } from "react-router-dom";
import AdminAccounts from "./pages/admin/AdminAccounts";
import AdminOrganizations from "./pages/admin/AdminOrganizations";
import AdminJobRuns from "./pages/admin/AdminJobRuns";
import AdminServerSettings from "./pages/admin/AdminServerSettings";
import AdminSetup from "./pages/admin/AdminSetup";
import AdminUpdates from "./pages/admin/AdminUpdates";
import AdminSignIns from "./pages/admin/AdminSignIns";
import Overview from "./pages/Overview";
import Onboarding from "./pages/Onboarding";
import Domains from "./pages/Domains";
import DomainReports from "./pages/domain-detail/DomainReports";
import DomainTlsReports from "./pages/domain-detail/DomainTlsReports";
import DomainDetailLayout from "./pages/domain-detail/DomainDetailLayout";
import OverviewTab from "./pages/domain-detail/OverviewTab";
import FixesTab from "./pages/domain-detail/FixesTab";
import ProtectionTab from "./pages/domain-detail/ProtectionTab";
import DnsChecksTab from "./pages/domain-detail/DnsChecksTab";
import SendersTab from "./pages/domain-detail/SendersTab";
import InboundTab from "./pages/domain-detail/InboundTab";
import CustomerLog from "./pages/CustomerLog";
import Customers from "./pages/Customers";
import Team from "./pages/Team";
import SettingsLayout from "./pages/SettingsLayout";
import GeneralTab, { AdviceTab, PasskeyRequirement } from "./pages/settings/GeneralTab";
import AccountTab from "./pages/settings/AccountTab";
import DomainsTab from "./pages/settings/DomainsTab";
import ProviderAccessTab from "./pages/settings/ProviderAccessTab";
import SignInActivityTab from "./pages/settings/SignInActivityTab";
import SignInTab from "./pages/settings/SignInTab";
import Shell from "./components/Shell";
import AdminShell from "./components/AdminShell";
import RequireAuth from "./components/RequireAuth";
import RequireAdminAuth from "./components/RequireAdminAuth";

export default function App() {
  return (
    <Routes>
      <Route
        path="/admin"
        element={
          <RequireAdminAuth>
            <AdminShell>
              <AdminOrganizations />
            </AdminShell>
          </RequireAdminAuth>
        }
      />
      <Route
        path="/admin/job-runs"
        element={
          <RequireAdminAuth>
            <AdminShell>
              <AdminJobRuns />
            </AdminShell>
          </RequireAdminAuth>
        }
      />
      <Route
        path="/admin/sign-ins"
        element={
          <RequireAdminAuth>
            <AdminShell>
              <AdminSignIns />
            </AdminShell>
          </RequireAdminAuth>
        }
      />
      <Route
        path="/admin/accounts"
        element={
          <RequireAdminAuth>
            <AdminShell>
              <AdminAccounts />
            </AdminShell>
          </RequireAdminAuth>
        }
      />
      <Route
        path="/admin/updates"
        element={
          <RequireAdminAuth>
            <AdminShell>
              <AdminUpdates />
            </AdminShell>
          </RequireAdminAuth>
        }
      />
      <Route
        path="/admin/settings"
        element={
          <RequireAdminAuth>
            <AdminShell>
              <AdminServerSettings />
            </AdminShell>
          </RequireAdminAuth>
        }
      />
      <Route
        path="/admin/setup"
        element={
          <RequireAdminAuth>
            <AdminShell>
              <AdminSetup />
            </AdminShell>
          </RequireAdminAuth>
        }
      />
      <Route
        path="/"
        element={
          <RequireAuth>
            <Shell>
              <Overview />
            </Shell>
          </RequireAuth>
        }
      />
      <Route
        path="/onboarding"
        element={
          <RequireAuth>
            <Shell>
              <Onboarding />
            </Shell>
          </RequireAuth>
        }
      />
      <Route
        path="/domains"
        element={
          <RequireAuth>
            <Shell>
              <Domains />
            </Shell>
          </RequireAuth>
        }
      />
      <Route
        path="/domains/:domainId"
        element={
          <RequireAuth>
            <Shell>
              <DomainDetailLayout />
            </Shell>
          </RequireAuth>
        }
      >
        <Route index element={<OverviewTab />} />
        <Route path="fixes" element={<FixesTab />} />
        <Route path="protection" element={<ProtectionTab />} />
        <Route path="dns" element={<DnsChecksTab />} />
        <Route path="senders" element={<SendersTab />} />
        <Route path="inbound" element={<InboundTab />} />
        <Route path="reports" element={<DomainReports />} />
        <Route path="tls-reports" element={<DomainTlsReports />} />
      </Route>
      <Route
        path="/customers"
        element={
          <RequireAuth>
            <Shell>
              <Customers />
            </Shell>
          </RequireAuth>
        }
      />
      <Route
        path="/customers/activity"
        element={
          <RequireAuth>
            <Shell>
              <CustomerLog />
            </Shell>
          </RequireAuth>
        }
      />
      <Route
        path="/team"
        element={
          <RequireAuth>
            <Shell>
              <Team />
            </Shell>
          </RequireAuth>
        }
      />
      <Route
        path="/settings"
        element={
          <RequireAuth>
            <Shell>
              <SettingsLayout />
            </Shell>
          </RequireAuth>
        }
      >
        <Route index element={<GeneralTab />} />
        <Route path="advice" element={<AdviceTab />} />
        <Route path="account" element={<AccountTab />} />
        <Route path="domains" element={<DomainsTab />} />
        <Route path="sign-in" element={<><SignInTab /><PasskeyRequirement /></>} />
        <Route path="sign-in-activity" element={<SignInActivityTab />} />
        <Route path="provider-access" element={<ProviderAccessTab />} />
      </Route>
    </Routes>
  );
}
