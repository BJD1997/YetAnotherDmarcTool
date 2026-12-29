import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { api } from "../../api/client";
import type { Organization } from "../../api/types";
import type { PolicyBuilderData } from "../../api/policyBuilder";
import { makeTestQueryClient } from "../../test/render";
import PolicyBuilder from "./PolicyBuilder";

vi.mock("../../api/client", () => ({
  api: { get: vi.fn(), post: vi.fn(), delete: vi.fn(), patch: vi.fn() },
  ApiError: class ApiError extends Error {},
}));
const auth = vi.hoisted(() => ({ role: "org_admin" }));
vi.mock("../../auth/AuthContext", () => ({ useAuth: () => ({ user: { role: auth.role } }) }));

const getMock = vi.mocked(api.get);

const ORG: Organization = {
  id: "org-1",
  name: "Test Org",
  status: "active",
  entra_tenant_id: null,
  sign_in_provider: "none",
  is_operator: false,
  spf_all_qualifier_mode: "strict",
  is_demo_read_only: false,
  report_sender_check: "standard",
  rating_window_days: 90,
  min_messages_to_enforce: 50,
  ask_ai_enabled: false,
  entra_consent_urls: null,
  microsoft_mailbox_available: false,
  google_mailbox: null,
};

function builderData(overrides: Partial<PolicyBuilderData> = {}): PolicyBuilderData {
  return {
    current_record: null,
    current_record_lookup_error: false,
    rua_destination: { status: "correct", current_targets: [] },
    min_messages: { value: 50, total: 0, domain_override: null, organization_default: 50 },
    org_mailbox_address: "reports@example.com",
    hosted_report_address: null,
    has_own_mailbox: true,
    policy_stability_days: 0,
    recommendation: { policy: "none", np: null, reasoning: "No reports yet.", blocked: false, blocking_reason: null },
    inherited_policy: null,
    ...overrides,
  };
}

async function renderBuilder(data: PolicyBuilderData, hostedMailboxReady = true) {
  getMock.mockImplementation(async (url: string) => {
    if (url.includes("/dmarc/policy-builder")) return data;
    if (url.includes("/organizations/current")) return ORG;
    if (url.includes("/onboarding/status")) return { hosted_mailbox_ready: hostedMailboxReady, has_mailbox: true, has_sign_in_provider: true };
    throw new Error(`unexpected URL in test: ${url}`);
  });
  const queryClient = makeTestQueryClient();
  const utils = render(
    <QueryClientProvider client={queryClient}>
      <PolicyBuilder domainId="domain-1" domainName="web02.example.com" onClose={() => {}} />
    </QueryClientProvider>,
  );
  // "Enforcement" only renders once `data` has loaded — the modal header
  // above it renders during the loading state too, so waiting on that
  // instead would race ahead of the seeding effect this file is testing.
  await screen.findByText("Enforcement");
  return utils;
}

beforeEach(() => {
  getMock.mockReset();
  auth.role = "org_admin";
});

describe("PolicyBuilder seeding", () => {
  it("carries over np= (and other existing tags) from the current record instead of the recommendation", async () => {
    await renderBuilder(
      builderData({
        current_record: {
          raw: "v=DMARC1; p=none; np=reject; adkim=r; aspf=r; rua=mailto:reports@example.com",
          tags: { v: "DMARC1", p: "none", np: "reject", adkim: "r", aspf: "r", rua: "mailto:reports@example.com" },
        },
        // The recommendation deliberately disagrees with np= to prove the
        // form seeds from current_record, not from this.
        recommendation: { policy: "none", np: null, reasoning: "No reports yet.", blocked: false, blocking_reason: null },
      }),
    );

    expect(screen.getByTestId("generated-record").textContent).toContain("np=reject");
  });

  it("carries over sp= and strict alignment from the current record", async () => {
    await renderBuilder(
      builderData({
        current_record: {
          raw: "v=DMARC1; p=reject; sp=quarantine; adkim=s; aspf=s",
          tags: { v: "DMARC1", p: "reject", sp: "quarantine", adkim: "s", aspf: "s" },
        },
        org_mailbox_address: null,
      }),
    );

    expect(screen.getByDisplayValue("Quarantine")).toBeInTheDocument(); // the sp= select
    // Advanced alignment starts collapsed — open it before checking adkim/aspf.
    fireEvent.click(screen.getByText("Show advanced alignment settings"));
    const strictSelects = screen.getAllByDisplayValue("Strict");
    expect(strictSelects).toHaveLength(2); // adkim and aspf
    expect(screen.getByTestId("generated-record").textContent).toBe("v=DMARC1; p=reject; sp=quarantine; adkim=s; aspf=s");
  });

  it("falls back to the recommendation's policy/np when there is no current record at all", async () => {
    await renderBuilder(
      builderData({
        current_record: null,
        org_mailbox_address: null,
        recommendation: { policy: "quarantine", np: "reject", reasoning: "Ready.", blocked: false, blocking_reason: null },
      }),
    );

    expect(screen.getByTestId("generated-record").textContent).toBe("v=DMARC1; p=quarantine; np=reject; adkim=r; aspf=r");
  });

  it("does not warn when the seeded state exactly matches the current record", async () => {
    await renderBuilder(
      builderData({
        current_record: { raw: "v=DMARC1; p=reject; np=reject", tags: { v: "DMARC1", p: "reject", np: "reject" } },
      }),
    );

    expect(screen.queryByText("This weakens your current policy")).not.toBeInTheDocument();
  });

  it("warns when the user weakens an already-published policy", async () => {
    await renderBuilder(
      builderData({
        current_record: { raw: "v=DMARC1; p=reject; np=reject", tags: { v: "DMARC1", p: "reject", np: "reject" } },
      }),
    );

    fireEvent.click(screen.getByRole("button", { name: "Monitor only" }));

    expect(await screen.findByText("This weakens your current policy")).toBeInTheDocument();
    expect(screen.getByText("p=reject → p=none")).toBeInTheDocument();
  });

  it("does not warn when 'Same as main policy' resolves to the same strength as the current explicit sp=", async () => {
    // Regression: p=reject and sp=reject already published, both explicit.
    // Switching sp= to "Same as main policy" (blank) must NOT warn — it
    // resolves to p=reject, identical to what's already published. The bug
    // treated blank/inherited as if it meant p=none, the weakest possible
    // reading, regardless of what it actually inherits from.
    await renderBuilder(
      builderData({
        current_record: { raw: "v=DMARC1; p=reject; sp=reject", tags: { v: "DMARC1", p: "reject", sp: "reject" } },
      }),
    );

    fireEvent.change(screen.getByDisplayValue("Reject"), { target: { value: "" } });

    expect(screen.queryByText("This weakens your current policy")).not.toBeInTheDocument();
  });

  it("labels a current value that was only inherited, not published", async () => {
    await renderBuilder(
      builderData({ current_record: { raw: "v=DMARC1; p=reject", tags: { v: "DMARC1", p: "reject" } } }),
    );

    fireEvent.change(screen.getByDisplayValue("Same as main domain"), { target: { value: "none" } });

    expect(await screen.findByText("sp=reject (inherited) → sp=none")).toBeInTheDocument();
  });

  it("makes no weakening claim about a published tag it can't parse", async () => {
    // A malformed sp= isn't a validly-inheriting reject — claiming
    // "sp=reject → ..." about it would describe a policy that isn't in force.
    await renderBuilder(
      builderData({
        current_record: { raw: "v=DMARC1; p=reject; sp=bogus", tags: { v: "DMARC1", p: "reject", sp: "bogus" } },
      }),
    );

    fireEvent.click(screen.getByRole("button", { name: "Monitor only" }));

    expect(await screen.findByText("p=reject → p=none")).toBeInTheDocument();
    expect(screen.queryByText(/^sp=/)).not.toBeInTheDocument();
    expect(screen.queryByText(/^np=/)).not.toBeInTheDocument();
  });
});

describe("PolicyBuilder report destination", () => {
  it("shows the own mailbox as destination and the hosted address once, unticked, with a remove button", async () => {
    await renderBuilder(
      builderData({
        org_mailbox_address: "reports@gtest.example",
        hosted_report_address: "reports+421da980d918@hosted.example",
        has_own_mailbox: true,
        rua_destination: { status: "not_configured", current_targets: [] },
      }),
    );

    expect(screen.getByText("reports@gtest.example")).toBeInTheDocument();
    expect(screen.getAllByText("reports+421da980d918@hosted.example")).toHaveLength(1);
    expect(screen.getByRole("checkbox", { name: /reports\+421da980d918/ })).not.toBeChecked();
    expect(screen.getByRole("button", { name: /Remove hosted address/ })).toBeInTheDocument();
    expect(screen.getByTestId("generated-record").textContent).toMatch(/rua=mailto:reports@gtest.example(?!,)/);
  });

  it("shows a hosted-only destination once and offers no remove button", async () => {
    await renderBuilder(
      builderData({
        org_mailbox_address: "reports+abc@hosted.example",
        hosted_report_address: "reports+abc@hosted.example",
        has_own_mailbox: false,
        rua_destination: { status: "not_configured", current_targets: [] },
      }),
    );

    expect(screen.getAllByText("reports+abc@hosted.example")).toHaveLength(1);
    expect(screen.queryByRole("button", { name: /Remove hosted address/ })).not.toBeInTheDocument();
  });

  it("ticks a hosted address that is already published", async () => {
    await renderBuilder(
      builderData({
        org_mailbox_address: "reports@example.com",
        hosted_report_address: "reports+abc@hosted.example",
        rua_destination: { status: "correct", current_targets: ["reports@example.com", "reports+abc@hosted.example"] },
      }),
    );

    await waitFor(() => expect(screen.getByRole("checkbox", { name: /reports\+abc/ })).toBeChecked());
  });

  it("offers a hosted address whenever the server can host one, whatever the sign-in", async () => {
    await renderBuilder(builderData({ org_mailbox_address: "dmarc@example.com", hosted_report_address: null }));

    expect(screen.getByRole("button", { name: /Also use a YetAnotherDmarcTool-hosted address/ })).toBeInTheDocument();
  });

  it("removes a published hosted address from the record and the form", async () => {
    vi.mocked(api.delete).mockResolvedValue(undefined);
    await renderBuilder(
      builderData({
        org_mailbox_address: "reports@example.com",
        hosted_report_address: "reports+abc@hosted.example",
        has_own_mailbox: true,
        rua_destination: { status: "correct", current_targets: ["reports@example.com", "reports+abc@hosted.example"] },
      }),
    );
    await waitFor(() => expect(screen.getByTestId("generated-record").textContent).toContain("reports+abc@hosted.example"));

    fireEvent.click(screen.getByRole("button", { name: /Remove hosted address/ }));

    await waitFor(() => expect(screen.queryByText("reports+abc@hosted.example")).not.toBeInTheDocument());
    expect(api.delete).toHaveBeenCalledWith("/domains/domain-1/hosted-report-address");
    expect(screen.getByTestId("generated-record").textContent).not.toContain("reports+abc");
  });

  it("offers no hosted address when the server cannot host one", async () => {
    await renderBuilder(builderData({ org_mailbox_address: null, hosted_report_address: null, has_own_mailbox: false }), false);

    expect(screen.queryByRole("button", { name: /hosted address/ })).not.toBeInTheDocument();
    expect(screen.getByText(/No mailbox connected/)).toBeInTheDocument();
  });
});

describe("PolicyBuilder for a subdomain covered by its parent", () => {
  const inherited = { from_domain: "example.com", policy: "reject" as const, tag: "p" as const, rua: ["r@example.com"] };

  it("says which parent policy covers the domain and where its reports go today", async () => {
    await renderBuilder(builderData({ rua_destination: { status: "not_configured", current_targets: [] }, inherited_policy: inherited }));

    expect(screen.getByText("Covered by example.com: p=reject")).toBeInTheDocument();
    expect(screen.getByText("r@example.com")).toBeInTheDocument();
    expect(screen.getByText("No record of its own yet")).toBeInTheDocument();
    expect(screen.queryByText("No DMARC record published yet")).not.toBeInTheDocument();
  });

  it("warns that monitor-only lowers what the parent gives today, and not once it matches", async () => {
    await renderBuilder(builderData({ inherited_policy: inherited }));

    expect(screen.getByText("This weakens your current policy")).toBeInTheDocument();
    expect(screen.getByText("p=reject (from example.com) → p=none")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Reject" }));
    await waitFor(() => expect(screen.queryByText("This weakens your current policy")).not.toBeInTheDocument());
  });
});

describe("PolicyBuilder messages needed", () => {
  it("lets an org admin set or clear this domain's override", async () => {
    const patchMock = vi.mocked(api.patch).mockResolvedValue({});
    await renderBuilder(builderData({ min_messages: { value: 25, total: 3, domain_override: null, organization_default: 25 } }));

    const select = screen.getByLabelText("Messages needed") as HTMLSelectElement;
    expect(select.value).toBe("");
    expect(select.options[0].textContent).toBe("Organization default (25)");

    fireEvent.change(select, { target: { value: "10" } });
    await waitFor(() => expect(patchMock).toHaveBeenCalledWith("/domains/domain-1", { min_messages_to_enforce: 10 }));
    fireEvent.change(select, { target: { value: "" } });
    await waitFor(() => expect(patchMock).toHaveBeenCalledWith("/domains/domain-1", { min_messages_to_enforce: null }));
  });

  it("isn't shown to members", async () => {
    auth.role = "member";
    await renderBuilder(builderData());

    expect(screen.queryByLabelText("Messages needed")).not.toBeInTheDocument();
  });
});
