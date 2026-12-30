import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi, beforeEach } from "vitest";

import { api } from "../../api/client";
import { renderWithAppProviders } from "../../test/render";
import AdminOrganizations from "./AdminOrganizations";

vi.mock("../../api/client", () => ({ api: { get: vi.fn(), post: vi.fn(), patch: vi.fn() } }));
vi.mock("../../auth/AdminAuthContext", () => ({
  useAdminAuth: () => ({ admin: { auth_type: "entra" } }),
}));
const getMock = vi.mocked(api.get);
beforeEach(() => {
  // Note: must be a block body, not `() => getMock.mockReset()` — mockReset()
  // returns the mock itself, and Vitest treats a function returned from
  // beforeEach as an implicit afterEach cleanup, which would then invoke
  // this mock a second time with no arguments after the test runs.
  getMock.mockReset();
});
// Some tests below use fake timers to drive the search debounce; always
// restore real ones afterward so a failure mid-test can't leak fake timers
// into later tests.
afterEach(() => vi.useRealTimers());

function org(name: string, overrides: Partial<Record<string, unknown>> = {}) {
  return {
    id: name, name, entra_tenant_id: null, sign_in_provider: "none", slug: name.toLowerCase(),
    google_workspace_domain: null, oidc_issuer: null, oidc_client_id: null, oidc_secret_set: false, status: "active", is_operator: false, created_at: "2026-01-01T00:00:00Z",
    mailbox_connection: null, entra_consent_urls: null, domain_count: 0, job_error_count_7d: 0, last_report_at: null,
    limits: { max_domains: null, max_pending_domains: null, sweep_budget_minutes: null, effective: { max_domains: 250, max_pending_domains: 25, sweep_budget_minutes: 30 } },
    dns_sweep_stats: null, verify_sweep_stats: null,
    expected_admin_email: null, has_org_admin: true,
    ...overrides,
  };
}

describe("AdminOrganizations", () => {
  it("shows the glanceable summary bar and a compact row per org, collapsed by default", async () => {
    getMock.mockResolvedValueOnce({
      organizations: [org("Alpha"), org("Beta")],
      has_more: false,
      // total (2) intentionally distinct from active/suspended/job-error counts below,
      // otherwise the "2" text is ambiguous (matches both the total and active Stat tiles).
      summary: { total: 2, active: 1, suspended: 1, orgs_with_job_errors_7d: 0 },
    });

    renderWithAppProviders(<AdminOrganizations />);

    await waitFor(() => expect(screen.getByText("Alpha")).toBeInTheDocument());
    expect(screen.getByText("2")).toBeInTheDocument(); // total in summary bar
    expect(screen.queryByPlaceholderText("tenant GUID")).not.toBeInTheDocument(); // detail hidden until expanded
  });

  it("shows an org's mailbox read-only, with only consent to change", async () => {
    getMock.mockResolvedValue({
      organizations: [
        org("Alpha", {
          mailbox_connection: {
            id: "m1", kind: "imap", mailbox_address: "dmarc@alpha.example", consent_status: "granted", consent_granted_at: null,
            last_sync_at: null, last_sync_status: null, last_sync_error: null,
          },
        }),
      ],
      has_more: false,
      summary: { total: 1, active: 1, suspended: 0, orgs_with_job_errors_7d: 0 },
    });
    vi.mocked(api.patch).mockResolvedValueOnce({});

    renderWithAppProviders(<AdminOrganizations />);
    fireEvent.click(await screen.findByText("Alpha"));

    expect(await screen.findByText("dmarc@alpha.example")).toBeInTheDocument();
    expect(screen.getByText("(IMAP)")).toBeInTheDocument();
    expect(screen.queryByPlaceholderText("dmarc-reports@org.com")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/admin/organizations/Alpha/mailbox-connection", { consent_status: "revoked" }));
  });

  it("sets Google Workspace as the provider and clears the others", async () => {
    getMock.mockResolvedValue({
      organizations: [org("Alpha")],
      has_more: false,
      summary: { total: 1, active: 1, suspended: 0, orgs_with_job_errors_7d: 0 },
    });
    vi.mocked(api.patch).mockResolvedValueOnce({});
    renderWithAppProviders(<AdminOrganizations />);
    fireEvent.click(await screen.findByText("Alpha"));

    fireEvent.change(await screen.findByLabelText("Sign-in provider"), { target: { value: "google" } });
    fireEvent.change(screen.getByPlaceholderText("Workspace domain, e.g. client.com"), { target: { value: "alpha.example" } });
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);

    await waitFor(() =>
      expect(api.patch).toHaveBeenCalledWith("/admin/organizations/Alpha", {
        entra_tenant_id: null, google_workspace_domain: "alpha.example", oidc_issuer: null,
      }),
    );
  });

  it("expands a row's detail on click", async () => {
    getMock.mockResolvedValueOnce({
      organizations: [org("Alpha")],
      has_more: false,
      summary: { total: 1, active: 1, suspended: 0, orgs_with_job_errors_7d: 0 },
    });

    renderWithAppProviders(<AdminOrganizations />);

    await waitFor(() => expect(screen.getByText("Alpha")).toBeInTheDocument());
    fireEvent.click(screen.getByText("Alpha"));
    expect(await screen.findByLabelText("Sign-in provider")).toBeInTheDocument();
  });

  it("restarts the query with the search term", async () => {
    getMock.mockResolvedValue({ organizations: [], has_more: false, summary: { total: 0, active: 0, suspended: 0, orgs_with_job_errors_7d: 0 } });

    renderWithAppProviders(<AdminOrganizations />);
    await waitFor(() => expect(getMock).toHaveBeenCalled());

    fireEvent.change(screen.getByPlaceholderText("Search organizations by name"), { target: { value: "acme" } });
    await waitFor(() => expect(getMock).toHaveBeenLastCalledWith(expect.stringContaining("search=acme")));
  });

  it("shows the empty-state message when the API returns zero organizations", async () => {
    getMock.mockResolvedValueOnce({
      organizations: [],
      has_more: false,
      summary: { total: 0, active: 0, suspended: 0, orgs_with_job_errors_7d: 0 },
    });

    renderWithAppProviders(<AdminOrganizations />);

    expect(await screen.findByText("No organizations yet. Create the first one above.")).toBeInTheDocument();
  });

  it("shows a loading state before data arrives", () => {
    getMock.mockImplementation(() => new Promise(() => {})); // never resolves — stays "loading" for the test

    renderWithAppProviders(<AdminOrganizations />);

    expect(screen.getByText("Loading…")).toBeInTheDocument();
  });

  it("clicking Load more fetches a second page with the correct before_id", async () => {
    getMock.mockImplementation(async (url: string) => {
      if (url.includes("before_id=Alpha")) {
        return { organizations: [org("Beta")], has_more: false, summary: null };
      }
      return {
        organizations: [org("Alpha")],
        has_more: true,
        summary: { total: 2, active: 2, suspended: 0, orgs_with_job_errors_7d: 0 },
      };
    });

    renderWithAppProviders(<AdminOrganizations />);

    await waitFor(() => expect(screen.getByText("Load more")).toBeInTheDocument());
    fireEvent.click(screen.getByText("Load more"));

    await waitFor(() => expect(screen.queryByText("Load more")).not.toBeInTheDocument());
    expect(getMock).toHaveBeenCalledWith(expect.stringContaining("before_id=Alpha"));
  });

  it("debounces the search input so rapid typing fires only one additional query", async () => {
    getMock.mockResolvedValue({ organizations: [], has_more: false, summary: { total: 0, active: 0, suspended: 0, orgs_with_job_errors_7d: 0 } });

    renderWithAppProviders(<AdminOrganizations />);
    await waitFor(() => expect(getMock).toHaveBeenCalledTimes(1)); // the initial, unfiltered load

    vi.useFakeTimers();
    const input = screen.getByPlaceholderText("Search organizations by name");
    act(() => {
      fireEvent.change(input, { target: { value: "a" } });
      fireEvent.change(input, { target: { value: "ac" } });
      fireEvent.change(input, { target: { value: "acm" } });
      fireEvent.change(input, { target: { value: "acme" } });
    });
    // The input itself must reflect every keystroke immediately, even
    // though the query is still debouncing.
    expect(input).toHaveValue("acme");

    act(() => {
      vi.advanceTimersByTime(299);
    });
    expect(getMock).toHaveBeenCalledTimes(1); // debounce window hasn't elapsed yet

    await act(async () => {
      vi.advanceTimersByTime(1);
    });
    vi.useRealTimers();

    await waitFor(() => expect(getMock).toHaveBeenCalledTimes(2)); // exactly one debounced query, not four
    expect(getMock).toHaveBeenLastCalledWith(expect.stringContaining("search=acme"));
  });

  it("grants platform admin access to an organization after confirmation", async () => {
    getMock.mockResolvedValue({
      organizations: [org("Alpha")],
      has_more: false,
      summary: { total: 1, active: 1, suspended: 0, orgs_with_job_errors_7d: 0 },
    });
    vi.mocked(api.patch).mockResolvedValueOnce(org("Alpha", { is_operator: true }));
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);

    renderWithAppProviders(<AdminOrganizations />);
    fireEvent.click(await screen.findByText("Alpha"));
    fireEvent.click(await screen.findByRole("button", { name: "Make this the operator organization" }));

    expect(confirmSpy).toHaveBeenCalledWith(expect.stringContaining("see and manage every organization"));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/admin/organizations/Alpha", { is_operator: true }));
    confirmSpy.mockRestore();
  });

  it("switches Protection on and off for an organization", async () => {
    const page = (overrides = {}) => ({
      organizations: [org("Alpha", overrides)],
      has_more: false,
      summary: { total: 1, active: 1, suspended: 0, orgs_with_job_errors_7d: 0 },
    });
    getMock.mockResolvedValue(page());
    vi.mocked(api.patch).mockResolvedValue({});
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);

    renderWithAppProviders(<AdminOrganizations />);
    fireEvent.click(await screen.findByText("Alpha"));
    expect(await screen.findByText(/Lets YADT publish and take back DMARC records/)).toHaveTextContent("Off by default");
    getMock.mockResolvedValue(page({ dns_changes_enabled: true }));
    fireEvent.click(screen.getByRole("button", { name: "Switch Protection on" }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/admin/organizations/Alpha", { dns_changes_enabled: true }));

    fireEvent.click(await screen.findByRole("button", { name: "Switch Protection off" }));
    expect(confirmSpy).toHaveBeenLastCalledWith(expect.stringContaining("go back to Shadow"));
    await waitFor(() => expect(api.patch).toHaveBeenLastCalledWith("/admin/organizations/Alpha", { dns_changes_enabled: false }));
    confirmSpy.mockRestore();
  });

  it("sets an organization's domain limit from a preset or a custom number", async () => {
    getMock.mockImplementation(async (url: string) =>
      url.includes("/users")
        ? []
        : { organizations: [org("Alpha")], has_more: false, summary: { total: 1, active: 1, suspended: 0, orgs_with_job_errors_7d: 0 } },
    );
    vi.mocked(api.patch).mockResolvedValue(org("Alpha"));

    renderWithAppProviders(<AdminOrganizations />);
    fireEvent.click(await screen.findByText("Alpha"));
    const select = await screen.findByRole("combobox", { name: "Domains" });

    fireEvent.change(select, { target: { value: "1000" } });
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/admin/organizations/Alpha", { max_domains: 1000 }));

    fireEvent.change(select, { target: { value: "custom" } });
    const custom = screen.getByRole("spinbutton", { name: "Domains, custom" });
    fireEvent.change(custom, { target: { value: "400" } });
    fireEvent.click(within(custom.parentElement!).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/admin/organizations/Alpha", { max_domains: 400 }));
  });

  it("lets a platform admin reset a local user's password from the org detail", async () => {
    getMock.mockImplementation(async (url: string) =>
      url.includes("/users")
        ? [{ id: "u1", email: "lone-admin@example.com", display_name: null, role: "org_admin", auth_method: "local",
             status: "active", mfa_enrolled: true, last_login_at: null }]
        : { organizations: [org("Alpha")], has_more: false, summary: { total: 1, active: 1, suspended: 0, orgs_with_job_errors_7d: 0 } },
    );
    vi.mocked(api.post).mockResolvedValueOnce({ setup_link: "https://dmarc.example/set-password?token=t" });
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);

    renderWithAppProviders(<AdminOrganizations />);
    fireEvent.click(await screen.findByText("Alpha"));
    fireEvent.click(await screen.findByRole("button", { name: "Reset password" }));

    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/admin/organizations/Alpha/users/u1/reset-password"));
    expect(await screen.findByText("https://dmarc.example/set-password?token=t")).toBeInTheDocument();
    confirmSpy.mockRestore();
  });

  it("offers local-user creation in every org, also next to a sign-in provider", async () => {
    getMock.mockImplementation(async (url: string) =>
      url.includes("/users")
        ? []
        : {
            organizations: [org("QA Agent", { is_operator: true }), org("Microsoft Org", { entra_tenant_id: "t-1", sign_in_provider: "microsoft" })],
            has_more: false,
            summary: { total: 2, active: 2, suspended: 0, orgs_with_job_errors_7d: 0 },
          },
    );

    renderWithAppProviders(<AdminOrganizations />);
    fireEvent.click(await screen.findByText("QA Agent"));
    expect(await screen.findByPlaceholderText("admin@client.com")).toBeInTheDocument();

    fireEvent.click(screen.getByText("QA Agent"));
    fireEvent.click(screen.getByText("Microsoft Org"));
    await screen.findByLabelText("Sign-in provider");
    expect(screen.getByPlaceholderText("admin@client.com")).toBeInTheDocument();
  });
});


describe("AdminOrganizations expected admin", () => {
  it("creates an organization with its break-glass account and shows the setup link", async () => {
    getMock.mockResolvedValue({ organizations: [], has_more: false, summary: { total: 0, active: 0, suspended: 0, orgs_with_job_errors_7d: 0 } });
    vi.mocked(api.post).mockResolvedValueOnce({ ...org("Acme"), break_glass_setup_link: "https://dmarc.example/set-password?token=abc" });
    renderWithAppProviders(<AdminOrganizations />);

    fireEvent.change(await screen.findByPlaceholderText("Organization name"), { target: { value: "Acme" } });
    fireEvent.change(screen.getByPlaceholderText("Break-glass account email"), { target: { value: "keys@acme.example" } });
    fireEvent.click(screen.getByRole("button", { name: /Create organization/ }));

    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/admin/organizations", { name: "Acme", break_glass_email: "keys@acme.example" }));
    expect(await screen.findByText("https://dmarc.example/set-password?token=abc")).toBeInTheDocument();
  });

  it("flags an organization without an org admin and offers Make org admin", async () => {
    getMock.mockImplementation(async (url: string) =>
      url.includes("/users")
        ? [{ id: "u1", email: "member@client.com", display_name: null, role: "member", auth_method: "entra", status: "active", mfa_enrolled: false, last_login_at: null }]
        : {
            organizations: [org("Microsoft Org", { entra_tenant_id: "t-1", sign_in_provider: "microsoft", has_org_admin: false, expected_admin_email: "it-admin@client.com" })],
            has_more: false,
            summary: { total: 1, active: 1, suspended: 0, orgs_with_job_errors_7d: 0 },
          },
    );
    renderWithAppProviders(<AdminOrganizations />);

    expect(await screen.findByText("no org admin")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Microsoft Org"));
    expect(await screen.findByDisplayValue("it-admin@client.com")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Make org admin" })).toBeInTheDocument();
  });
});
