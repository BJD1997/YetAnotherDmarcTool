import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { api, ApiError } from "../../api/client";
import type { PolicyChange, ProtectionAnalysis } from "../../api/protection";
import { fillDays } from "../../components/domain/PolicyImpactChart";
import { renderWithAppProviders } from "../../test/render";
import ProtectionTab from "./ProtectionTab";

vi.mock("../../api/client", async (importOriginal) => ({
  ApiError: (await importOriginal<typeof import("../../api/client")>()).ApiError,
  api: { get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn() },
}));

const auth = vi.hoisted(() => ({ role: "org_admin" }));
vi.mock("../../auth/AuthContext", () => ({ useAuth: () => ({ user: { role: auth.role } }) }));

const outlet = vi.hoisted(() => ({ domain: { id: "d1", name: "example.com", verification_status: "verified" } }));
vi.mock("react-router-dom", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react-router-dom")>()),
  useOutletContext: () => outlet.domain,
}));

const RECORD = "v=DMARC1; p=quarantine; rua=mailto:reports@example.com";

function change(overrides: Partial<PolicyChange> = {}): PolicyChange {
  return {
    id: "c1",
    created_at: "2026-12-28T08:00:00Z",
    kind: "step_up",
    mode: "shadow",
    status: "proposed",
    old_policy: "none",
    new_policy: "quarantine",
    old_record: "v=DMARC1; p=none; rua=mailto:reports@example.com",
    new_record: RECORD,
    reasons: ["No real sender would be hit"],
    actor: "engine",
    error: null,
    applied_at: null,
    verified_at: null,
    ...overrides,
  };
}

function analysis(overrides: Partial<ProtectionAnalysis> = {}): ProtectionAnalysis {
  return {
    domain: "example.com",
    today: "2026-12-29",
    window_days: 90,
    current_policy: "none",
    policy_since: "2026-10-01",
    counts: {},
    senders: [
      {
        key: "google.com", name: "Google Workspace", kind: "Email Provider", source: "spf", verdict: "yours", confidence: 0.9,
        reasons: ["Nearly all of it passes DMARC"], fix: null, volume: 1200, passing: 1188, days_seen: 60,
        first_day: "2026-10-01", last_day: "2026-12-28", quiet_days: 1, ips: 14,
      },
      {
        key: "mailer.example.net", name: "mailer.example.net", kind: null, source: "ptr", verdict: "unexplained", confidence: 0.3,
        reasons: ["Seen on one day only"], fix: null, volume: 40, passing: 0, days_seen: 1,
        first_day: "2026-12-20", last_day: "2026-12-20", quiet_days: 9, ips: 1,
      },
      {
        key: "pool:unnamed", name: "Unnamed senders", kind: null, source: "ip", verdict: "forged", confidence: 0.8,
        reasons: ["Nothing passes for anybody"], fix: null, volume: 300, passing: 0, days_seen: 12,
        first_day: "2026-11-01", last_day: "2026-12-27", quiet_days: 2, ips: 90,
      },
    ],
    policies: {
      quarantine: { real_hit: 0, forwarded_hit: 7, forged_blocked: 300, unexplained_hit: 40, by_day: [{ day: "2026-12-20", real: 0, forwarded: 0, forged: 10, unexplained: 40 }] },
      reject: { real_hit: 0, forwarded_hit: 9, forged_blocked: 300, unexplained_hit: 40, by_day: [] },
    },
    decision: { action: "step_up", policy: "quarantine", reasons: ["No real sender would be hit", "p=none held for 14 days"] },
    mode: "shadow",
    dns_changes_enabled: false,
    has_dns_connection: false,
    published_record: { raw: "v=DMARC1; p=none; rua=mailto:reports@example.com", lookup_failed: false },
    proposed_record: RECORD,
    computed_at: "2026-12-29T06:00:00Z",
    delegation: { status: "not_delegated", target: "abc._dmarc.provider.example", instruction: "Create a CNAME at _dmarc.example.com to abc._dmarc.provider.example.", checked_at: null },
    latest_change: change(),
    can_apply: false,
    cannot_apply_reason: null,
    reviews: {},
    ...overrides,
  };
}

const getMock = vi.mocked(api.get);

function serve(data: ProtectionAnalysis, changes: PolicyChange[] = []) {
  getMock.mockImplementation(async (path: string) =>
    path.includes("/changes") ? { changes, has_more: false } : data,
  );
}

beforeEach(() => {
  vi.mocked(api.get).mockReset();
  vi.mocked(api.post).mockReset();
  vi.mocked(api.put).mockReset();
  vi.mocked(api.patch).mockReset();
  auth.role = "org_admin";
});

describe("ProtectionTab", () => {
  it("shows the decision, its record and the senders", async () => {
    serve(analysis());
    renderWithAppProviders(<ProtectionTab />);

    expect(await screen.findByRole("heading", { name: "Ready to step up to p=quarantine" })).toBeInTheDocument();
    expect(screen.getByText("p=none held for 14 days")).toBeInTheDocument();
    expect(screen.getByLabelText("Proposed record")).toHaveTextContent(RECORD);
    expect(screen.getByText("Shadow mode: nothing is changed. Copy the record to publish it yourself.")).toBeInTheDocument();
    expect(screen.getByText(/Only the platform admin can switch them on/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Publish this record now" })).not.toBeInTheDocument();

    const google = screen.getByRole("button", { name: /Google Workspace/ });
    expect(google).toHaveTextContent("Yours");
    expect(google).toHaveTextContent("99% pass");
    expect(screen.getByRole("button", { name: /mailer\.example\.net/ })).toHaveTextContent("Unexplained");
    expect(screen.getByText("Create a CNAME at _dmarc.example.com to abc._dmarc.provider.example.")).toBeInTheDocument();
    expect(await screen.findByText("No changes yet.")).toBeInTheDocument();
  });

  it("says so when there are no reports", async () => {
    serve(analysis({ senders: [], decision: { action: "hold", policy: "none", reasons: [] }, proposed_record: null }));
    renderWithAppProviders(<ProtectionTab />);

    expect(await screen.findByText(/No reports yet/)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Senders" })).not.toBeInTheDocument();
  });

  it("shows the error when the analysis can't be loaded", async () => {
    getMock.mockRejectedValue(new ApiError(500, "boom"));
    renderWithAppProviders(<ProtectionTab />);

    expect(await screen.findByRole("alert")).toHaveTextContent("boom");
  });

  it("works with an answer that lacks the newer fields", async () => {
    const old = analysis();
    for (const key of ["computed_at", "delegation", "latest_change", "can_apply", "cannot_apply_reason", "reviews"] as const) delete old[key];
    serve(old);
    renderWithAppProviders(<ProtectionTab />);

    expect(await screen.findByRole("heading", { name: "Senders" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Hosted record" })).not.toBeInTheDocument();
  });

  it("saves a review and shows the fresh analysis", async () => {
    const before = analysis();
    serve(before);
    const after = analysis({
      senders: before.senders.map((s) => (s.key === "mailer.example.net" ? { ...s, verdict: "misconfigured", fix: "Add its DKIM key." } : s)),
      reviews: { "mailer.example.net": "approved" },
    });
    vi.mocked(api.put).mockResolvedValue(after);
    const user = userEvent.setup();
    renderWithAppProviders(<ProtectionTab />);

    await user.click(await screen.findByRole("button", { name: /mailer\.example\.net/ }));
    expect(screen.getByText("Seen on one day only")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "It is mine" }));

    expect(api.put).toHaveBeenCalledWith("/domains/d1/protection/reviews", { sender_key: "mailer.example.net", status: "approved" });
    expect(await screen.findByText("Add its DKIM key.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /mailer\.example\.net/ })).toHaveTextContent("Set up wrong");
    expect(screen.queryByRole("button", { name: "It is mine" })).not.toBeInTheDocument();

    vi.mocked(api.put).mockResolvedValue(before);
    await user.click(screen.getByRole("button", { name: "Undo" }));
    expect(api.put).toHaveBeenLastCalledWith("/domains/d1/protection/reviews", { sender_key: "mailer.example.net", status: null });
  });

  it("offers only 'Not mine' for the pooled sender", async () => {
    serve(analysis());
    const user = userEvent.setup();
    renderWithAppProviders(<ProtectionTab />);

    await user.click(await screen.findByRole("button", { name: /Unnamed senders/ }));
    expect(screen.getByRole("button", { name: "Not mine" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "It is mine" })).not.toBeInTheDocument();
  });

  it("shows a viewer no action buttons", async () => {
    auth.role = "member";
    serve(analysis({ mode: "live", dns_changes_enabled: true, can_apply: true }), [change({ mode: "live", status: "applied" })]);
    const user = userEvent.setup();
    renderWithAppProviders(<ProtectionTab />);

    await user.click(await screen.findByRole("button", { name: /mailer\.example\.net/ }));
    expect(screen.getByText("Seen on one day only")).toBeInTheDocument();
    expect(await screen.findByText("Step up to p=quarantine")).toBeInTheDocument();
    for (const name of ["It is mine", "Not mine", "Publish this record now", "Recalculate", "Check again", "Step back to the previous record"]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    }
    expect(screen.queryByRole("combobox", { name: "Mode" })).not.toBeInTheDocument();
  });

  it("publishes the record only after a confirm", async () => {
    serve(analysis({ mode: "live", dns_changes_enabled: true, can_apply: true }));
    vi.mocked(api.post).mockResolvedValue(change({ mode: "live", status: "applied" }));
    const user = userEvent.setup();
    renderWithAppProviders(<ProtectionTab />);

    await user.click(await screen.findByRole("button", { name: "Publish this record now" }));
    expect(api.post).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(api.post).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "Publish this record now" }));
    await user.click(screen.getByRole("button", { name: "Yes, publish it" }));
    expect(api.post).toHaveBeenCalledWith("/domains/d1/protection/changes/c1/apply");
    expect(await screen.findByText("The record is published.")).toBeInTheDocument();
  });

  it("says why the record can't be published", async () => {
    serve(analysis({ mode: "live", dns_changes_enabled: true, can_apply: false, cannot_apply_reason: "The CNAME is not in place yet." }));
    renderWithAppProviders(<ProtectionTab />);

    expect(await screen.findByText("The CNAME is not in place yet.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Publish this record now" })).not.toBeInTheDocument();
  });

  it("shows the server's words when live mode is refused", async () => {
    serve(analysis());
    vi.mocked(api.patch).mockRejectedValue(new ApiError(409, "DNS changes are not switched on for this organization."));
    const user = userEvent.setup();
    renderWithAppProviders(<ProtectionTab />);

    await user.selectOptions(await screen.findByRole("combobox", { name: /Mode/ }), "live");
    expect(api.patch).toHaveBeenCalledWith("/domains/d1", { protection_mode: "live" });
    expect(await screen.findByRole("alert")).toHaveTextContent("DNS changes are not switched on for this organization.");
    expect(screen.getByRole("combobox", { name: /Mode/ })).toHaveValue("shadow");
  });

  it("puts the previous record back from the history after a confirm", async () => {
    serve(analysis({ mode: "live", dns_changes_enabled: true, current_policy: "quarantine", can_step_back: true }), [
      change({ id: "c2", mode: "live", status: "verified", applied_at: "2026-12-28T09:00:00Z" }),
      change({ id: "c1" }),
    ]);
    vi.mocked(api.post).mockResolvedValue({});
    const user = userEvent.setup();
    renderWithAppProviders(<ProtectionTab />);

    const history = (await screen.findByRole("heading", { name: "History" })).closest("section")!;
    await user.click(await within(history).findByRole("button", { name: "Step back to the previous record" }));
    expect(api.post).not.toHaveBeenCalled();
    await user.click(within(history).getByRole("button", { name: "Yes, step back" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/domains/d1/protection/step-back"));
  });

  it("offers no step back when the server says there is none to make", async () => {
    serve(analysis({ mode: "live", dns_changes_enabled: true, current_policy: "quarantine", can_step_back: false }), [
      change({ id: "c2", mode: "live", status: "verified", applied_at: "2026-12-28T09:00:00Z" }),
    ]);
    renderWithAppProviders(<ProtectionTab />);

    const history = (await screen.findByRole("heading", { name: "History" })).closest("section")!;
    expect(await within(history).findByText("Published and checked")).toBeInTheDocument();
    expect(within(history).queryByRole("button", { name: "Step back to the previous record" })).not.toBeInTheDocument();
  });

  it("lists senders that are new since the policy became strict", async () => {
    serve(
      analysis({
        current_policy: "quarantine",
        new_senders: [
          { key: "svc:sendgrid/other", name: "SendGrid (not set up for example.nl)", verdict: "unexplained", first_day: "2026-12-27", messages: 42 },
        ],
      }),
    );
    renderWithAppProviders(<ProtectionTab />);

    const senders = (await screen.findByRole("heading", { name: "Senders" })).closest("section")!;
    const notice = within(senders).getByRole("status");
    expect(notice).toHaveTextContent("SendGrid (not set up for example.nl): 42 messages failed, first seen 2026-12-27.");
  });

  it("lists real senders the current policy hits, above the senders", async () => {
    serve(
      analysis({
        current_policy: "quarantine",
        decision: { action: "hold", policy: "quarantine", reasons: ["Wait."], expected_loss: 12, loss_senders: ["Mailchimp"] },
        proposed_record: null,
        attention: [
          { key: "svc:mailchimp", name: "Mailchimp", why: "failing", messages: 1240, since: "2026-12-20" },
          { key: "mail.example.com", name: "mail.example.com", why: "own_name", messages: 1, since: "2026-12-01" },
          { key: "ip:192.0.2.0/24", name: "192.0.2.0/24", why: "approved", messages: 30, since: "2026-11-15" },
        ],
      }),
    );
    renderWithAppProviders(<ProtectionTab />);

    const notice = (await screen.findByText("Hit by the current policy.")).closest("div")!;
    expect(notice).toHaveTextContent("Real mail that p=quarantine stops, counted over the last 30 days");
    const [first, second, third] = within(notice).getAllByRole("listitem");
    expect(first).toHaveTextContent("Mailchimp: 1,240 messages, since 2026-12-20. It passed before.");
    expect(second).toHaveTextContent("mail.example.com: 1 message, since 2026-12-01. A server named in example.com.");
    expect(third).toHaveTextContent("192.0.2.0/24: 30 messages, since 2026-11-15. You approved it.");
    const senders = screen.getByRole("button", { name: /Google Workspace/ });
    expect(notice.compareDocumentPosition(senders) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("says what the next step up would cost", async () => {
    const decision = { action: "hold" as const, policy: "none" as const, reasons: ["Fix Mailchimp first."] };
    serve(analysis({ decision: { ...decision, expected_loss: 70.8, loss_senders: ["Mailchimp", "Zendesk"] }, proposed_record: null }));
    const first = renderWithAppProviders(<ProtectionTab />);
    expect(await screen.findByText("About 71 messages a month from Mailchimp and Zendesk would be hit at p=quarantine.")).toBeInTheDocument();
    first.unmount();

    serve(
      analysis({
        current_policy: "quarantine",
        decision: { ...decision, policy: "quarantine", expected_loss: 0.4, loss_senders: ["A", "B", "C", "D"] },
      }),
    );
    const second = renderWithAppProviders(<ProtectionTab />);
    expect(await screen.findByText("About 1 message a month from A, B and 2 others would be hit at p=reject.")).toBeInTheDocument();
    second.unmount();

    // Nothing to say at 0, for a step back, or at reject.
    for (const quiet of [
      analysis({ decision: { ...decision, expected_loss: 0, loss_senders: [] } }),
      analysis({ decision: { ...decision, expected_loss: null } }),
      analysis({ current_policy: "quarantine", decision: { action: "step_back", policy: "none", reasons: ["x"], expected_loss: 50, loss_senders: ["A"] } }),
      analysis({ current_policy: "reject", decision: { ...decision, policy: "reject", expected_loss: 50, loss_senders: ["A"] } }),
    ]) {
      serve(quiet);
      const view = renderWithAppProviders(<ProtectionTab />);
      await screen.findByRole("heading", { name: "Senders" });
      expect(screen.queryByText(/a month/)).not.toBeInTheDocument();
      view.unmount();
    }
  });

  it("shows the share of a sender's mail that usually fails", async () => {
    const [google, mailer, pool] = analysis().senders;
    serve(analysis({ senders: [{ ...google, baseline_rate: 0.0291 }, { ...mailer, baseline_rate: 0 }, { ...pool, baseline_rate: 0.004 }] }));
    renderWithAppProviders(<ProtectionTab />);

    await userEvent.click(await screen.findByRole("button", { name: /Google Workspace/ }));
    expect(screen.getByText(/Usually fails about 3% of its mail\./)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /mailer\.example\.net/ }));
    expect(screen.queryByText(/Usually fails/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Unnamed senders/ }));
    expect(screen.getByText(/Usually fails less than 1% of its mail\./)).toBeInTheDocument();
  });

  it("says so when the policy comes from the reports", async () => {
    serve(analysis({ current_policy: "quarantine", policy_source: "reports", published_record: { raw: null, lookup_failed: false } }));
    const first = renderWithAppProviders(<ProtectionTab />);
    expect(
      await screen.findByText(
        "No DMARC record was found in DNS. The latest reports show p=quarantine, so that is used here. Mail that fails the checks is sent to spam.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText("This domain has no DMARC record yet.")).not.toBeInTheDocument();
    first.unmount();

    serve(analysis({ current_policy: "reject", policy_source: "reports", published_record: { raw: null, lookup_failed: true } }));
    renderWithAppProviders(<ProtectionTab />);
    expect(await screen.findByText(/could not be looked up just now\. The latest reports show p=reject/)).toBeInTheDocument();
  });

  it("says once that a sender was reviewed", async () => {
    const base = analysis();
    serve({
      ...base,
      senders: base.senders.map((s) => (s.key === "google.com" ? { ...s, reasons: ["You approved this sender.", "1,188 of 1,200 passed DMARC."] } : s)),
      reviews: { "google.com": "approved" },
    });
    const user = userEvent.setup();
    renderWithAppProviders(<ProtectionTab />);

    await user.click(await screen.findByRole("button", { name: /Google Workspace/ }));
    expect(screen.getByText("You approved this sender.")).toBeInTheDocument();
    expect(screen.queryByText("You said this is yours.")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Undo" })).toBeInTheDocument();
  });

  it("gives every verdict the same kind of badge", async () => {
    const base = analysis();
    serve({ ...base, senders: [{ ...base.senders[0], verdict: "forwarded" }, base.senders[1]] });
    renderWithAppProviders(<ProtectionTab />);

    const forwarded = within(await screen.findByRole("button", { name: /Google Workspace/ })).getByText("Forwarded");
    const unexplained = within(screen.getByRole("button", { name: /mailer\.example\.net/ })).getByText("Unexplained");
    for (const badge of [forwarded, unexplained]) expect(badge).toHaveClass("badge", "protect-verdict");
  });

  it("names the settings when the server has no hosted record", async () => {
    serve(analysis({ hosted_configured: false }));
    renderWithAppProviders(<ProtectionTab />);

    const card = (await screen.findByRole("heading", { name: "Hosted record" })).closest("section")!;
    expect(card).toHaveTextContent("Not set up on this server");
    for (const name of ["HOSTED_DMARC_DOMAIN", "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ZONE_ID"]) expect(card).toHaveTextContent(name);
    expect(within(card).queryByRole("button", { name: "Check again" })).not.toBeInTheDocument();
    expect(within(card).queryByText(/Create a CNAME/)).not.toBeInTheDocument();
  });

  it("shows why the CNAME can't be created yet", async () => {
    const detail = "The record at _dmarc.example.com has pct=, which a hosted record cannot hold. Remove pct= from that record in the DNS of example.com first. Don't create the CNAME yet.";
    serve(analysis({ delegation: { status: "not_delegated", target: "t.example", instruction: "Create a CNAME.", checked_at: null, detail } }));
    renderWithAppProviders(<ProtectionTab />);

    expect(await screen.findByRole("alert")).toHaveTextContent(detail);
  });

  it("shows two steps and keeps the CNAME back until the record is copied", async () => {
    const record = "v=DMARC1; p=reject; rua=mailto:dmarc@example.com";
    const delegation = {
      status: "not_delegated" as const, target: "example.com._dmarc.provider.example", checked_at: null,
      instruction: "Create a CNAME record at _dmarc.example.com.", copy_record: record, copy_first: false, copied: false,
    };
    serve(analysis({ dns_changes_enabled: true, delegation }));
    vi.mocked(api.post).mockResolvedValue(analysis({ dns_changes_enabled: true, delegation: { ...delegation, copied: true, prepared: true } }));
    const user = userEvent.setup();
    renderWithAppProviders(<ProtectionTab />);

    const card = (await screen.findByRole("heading", { name: "Hosted record" })).closest("section")!;
    const [one, two] = within(card).getAllByRole("listitem");
    expect(one).toHaveTextContent("Copy the current record");
    expect(within(one).getByLabelText("Current record")).toHaveTextContent(record);
    expect(two).toHaveTextContent("Create the CNAME");
    expect(two).toHaveTextContent("Do step 1 first.");
    expect(two).toHaveAttribute("aria-disabled", "true");

    await user.click(within(one).getByRole("button", { name: "Copy the record" }));
    expect(api.post).toHaveBeenCalledWith("/domains/d1/protection/delegation/check");
    expect(await within(card).findByText("The record is copied. Creating the CNAME now changes nothing for receivers.")).toBeInTheDocument();
    const after = within(card).getAllByRole("listitem")[1];
    expect(after).not.toHaveTextContent("Do step 1 first.");
    expect(after).toHaveAttribute("aria-disabled", "false");
    expect(within(card).queryByRole("button", { name: "Copy the record" })).not.toBeInTheDocument();
  });

  it("offers a first record when the domain has none", async () => {
    const first = "v=DMARC1; p=none; rua=mailto:abc+reports@hosted.example";
    serve(analysis({
      dns_changes_enabled: true, current_policy: null, published_record: { raw: null, lookup_failed: false },
      delegation: { status: "missing", target: "t.example", instruction: "Create a CNAME.", checked_at: null, copy_record: first, copy_first: true, copied: false },
    }));
    renderWithAppProviders(<ProtectionTab />);

    const card = (await screen.findByRole("heading", { name: "Hosted record" })).closest("section")!;
    expect(within(card).getByText("Start with a first record")).toBeInTheDocument();
    expect(within(card).getByLabelText("First record")).toHaveTextContent(first);
    expect(within(card).getByRole("button", { name: "Use this record" })).toBeInTheDocument();
    expect(card).toHaveTextContent("Do step 1 first.");
  });

  it("shows an empty hosted record as an error and publishes the last record after a confirm", async () => {
    const record = "v=DMARC1; p=reject; rua=mailto:dmarc@example.com";
    const empty = analysis({
      mode: "off", dns_changes_enabled: true, current_policy: null, proposed_record: null,
      published_record: { raw: null, lookup_failed: false, hosted_empty: true },
      delegation: {
        status: "empty", target: "t.example", instruction: null, checked_at: null,
        recovery: { record, source: "seen", seen_at: "2026-12-28T09:00:00Z", detail: null, can_publish: true },
      },
    });
    serve(empty);
    vi.mocked(api.post).mockResolvedValue({
      ...analysis({ delegation: { status: "ok", target: "t.example", instruction: null, checked_at: null } }),
      change: change({ kind: "restore", status: "verified" }),
    });
    const user = userEvent.setup();
    renderWithAppProviders(<ProtectionTab />);

    const card = (await screen.findByRole("heading", { name: "Hosted record" })).closest("section")!;
    expect(within(card).getByRole("alert")).toHaveTextContent("example.com has no DMARC record now.");
    expect(card).toHaveTextContent("Empty: no DMARC record");
    expect(card).toHaveTextContent("The last record YADT saw");
    expect(within(card).getByLabelText("Record to put back")).toHaveTextContent(record);
    // The current policy is not taken from the reports.
    const where = screen.getByRole("heading", { name: "Where this domain is" }).closest("section")!;
    expect(within(where).getByRole("alert")).toHaveTextContent("example.com has no DMARC record now.");

    await user.click(within(card).getByRole("button", { name: "Publish this record" }));
    expect(api.post).not.toHaveBeenCalled();
    await user.click(within(card).getByRole("button", { name: "Yes, publish it" }));
    expect(api.post).toHaveBeenCalledWith("/domains/d1/protection/delegation/publish", { record });
    expect(await within(card).findByText("The record is published.")).toBeInTheDocument();
    expect(card).toHaveTextContent("Connected");
  });

  it("asks to check a record YADT never saw, and says so when there is none", async () => {
    const built = "v=DMARC1; p=reject; rua=mailto:abc+reports@hosted.example";
    const empty = (recovery: NonNullable<ProtectionAnalysis["delegation"]>["recovery"]) =>
      analysis({ delegation: { status: "empty", target: "t.example", instruction: null, checked_at: null, recovery } });
    serve(empty({ record: built, source: "reports", seen_at: null, detail: null, can_publish: true }));
    const view = renderWithAppProviders(<ProtectionTab />);

    expect(await screen.findByText("YADT never saw this domain's record. Check this one before publishing.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Publish this record" })).toBeInTheDocument();
    view.unmount();

    const none = "YADT has no record to put back. Remove the CNAME at _dmarc.example.com, or add a TXT record at t.example by hand.";
    serve(empty({ record: null, source: null, seen_at: null, detail: none, can_publish: false }));
    renderWithAppProviders(<ProtectionTab />);
    expect(await screen.findByText(none)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Publish this record" })).not.toBeInTheDocument();
  });

  it("names a record that was put back in the history, and still offers the step back", async () => {
    serve(analysis({ mode: "live", dns_changes_enabled: true, current_policy: "quarantine", can_step_back: true }), [
      change({ id: "c3", kind: "restore", mode: "live", status: "verified", old_record: null, applied_at: "2026-12-29T09:00:00Z" }),
      change({ id: "c2", mode: "live", status: "verified", applied_at: "2026-12-28T09:00:00Z" }),
    ]);
    renderWithAppProviders(<ProtectionTab />);

    const history = (await screen.findByRole("heading", { name: "History" })).closest("section")!;
    expect(await within(history).findByText("Record put back at the empty hosted record (p=quarantine)")).toBeInTheDocument();
    expect(within(history).getByRole("button", { name: "Step back to the previous record" })).toBeInTheDocument();
  });

  it("loads older changes on request", async () => {
    getMock.mockImplementation(async (path: string) => {
      if (path.endsWith("/changes")) return { changes: [change({ id: "c9", new_policy: "reject" })], has_more: true };
      if (path.endsWith("/changes?before_id=c9")) return { changes: [change({ id: "c1" })], has_more: false };
      return analysis();
    });
    const user = userEvent.setup();
    renderWithAppProviders(<ProtectionTab />);

    const history = (await screen.findByRole("heading", { name: "History" })).closest("section")!;
    expect(await within(history).findByText("Step up to p=reject")).toBeInTheDocument();
    expect(within(history).queryByText("Step up to p=quarantine")).not.toBeInTheDocument();
    await user.click(within(history).getByRole("button", { name: "Show older" }));
    expect(await within(history).findByText("Step up to p=quarantine")).toBeInTheDocument();
    expect(within(history).queryByRole("button", { name: "Show older" })).not.toBeInTheDocument();
  });

  // A visiting engineer is an org admin to the page; the server says what they may publish.
  it("lets an engineer review senders but not publish or step back", async () => {
    serve(
      analysis({
        mode: "live", dns_changes_enabled: true, current_policy: "quarantine", can_apply: false, can_step_back: false,
        cannot_apply_reason: "Only an admin of your provider can change DNS.",
      }),
      [change({ id: "c2", mode: "live", status: "verified", applied_at: "2026-12-28T09:00:00Z" })],
    );
    const user = userEvent.setup();
    renderWithAppProviders(<ProtectionTab />);

    await user.click(await screen.findByRole("button", { name: /mailer\.example\.net/ }));
    expect(screen.getByRole("button", { name: "It is mine" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Recalculate" })).toBeInTheDocument();
    expect(screen.getByText("Only an admin of your provider can change DNS.")).toBeInTheDocument();
    expect(await screen.findByText("Published and checked")).toBeInTheDocument();
    for (const name of ["Publish this record now", "Step back to the previous record"]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    }
  });

  it("offers the MSP's admin both publish and step back", async () => {
    serve(analysis({ mode: "live", dns_changes_enabled: true, current_policy: "quarantine", can_apply: true, can_step_back: true }), [
      change({ id: "c2", mode: "live", status: "verified", applied_at: "2026-12-28T09:00:00Z" }),
    ]);
    renderWithAppProviders(<ProtectionTab />);

    expect(await screen.findByRole("button", { name: "Publish this record now" })).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Step back to the previous record" })).toBeInTheDocument();
  });

  it("recalculates and checks the CNAME again", async () => {
    serve(analysis());
    vi.mocked(api.post).mockResolvedValue(analysis({ decision: { action: "hold", policy: "none", reasons: ["A new sender showed up"] } }));
    const user = userEvent.setup();
    renderWithAppProviders(<ProtectionTab />);

    await user.click(await screen.findByRole("button", { name: "Check again" }));
    expect(api.post).toHaveBeenCalledWith("/domains/d1/protection/delegation/check");
    await user.click(screen.getByRole("button", { name: "Recalculate" }));
    expect(api.post).toHaveBeenCalledWith("/domains/d1/protection/refresh");
    expect(await screen.findByRole("heading", { name: "Stay at p=none for now" })).toBeInTheDocument();
  });
});

describe("fillDays", () => {
  it("gives every day of the window a row", () => {
    const days = fillDays([{ day: "2026-12-28", real: 1, forwarded: 0, forged: 2, unexplained: 0 }], "2026-12-29", 3);
    expect(days.map((d) => d.day)).toEqual(["2026-12-27", "2026-12-28", "2026-12-29"]);
    expect(days[1].forged).toBe(2);
    expect(days[0].forged).toBe(0);
  });
});
