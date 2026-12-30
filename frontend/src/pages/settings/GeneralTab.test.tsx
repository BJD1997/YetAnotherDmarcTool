import { fireEvent, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { api } from "../../api/client";
import { renderWithAppProviders } from "../../test/render";
import GeneralTab, { AdviceTab } from "./GeneralTab";

vi.mock("../../api/client", () => ({
  api: { patch: vi.fn(), get: vi.fn() },
  ApiError: class ApiError extends Error {},
}));
vi.mock("../../auth/AuthContext", () => ({
  useAuth: () => ({ user: { role: "org_admin" } }),
}));
const ORG = {
  id: "org-1",
  name: "Org",
  status: "active",
  entra_tenant_id: null,
  is_operator: false,
  spf_all_qualifier_mode: "strict",
  report_sender_check: "standard",
  rating_window_days: 90,
  min_messages_to_enforce: 50,
  ask_ai_enabled: false,
  is_demo_read_only: false,
  entra_consent_urls: null,
};
vi.mock("react-router-dom", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react-router-dom")>()),
  useOutletContext: () => outletOrg,
}));
let outletOrg: Omit<typeof ORG, "entra_tenant_id"> & { entra_tenant_id: string | null } = ORG;
const patchMock = vi.mocked(api.patch);

beforeEach(() => {
  outletOrg = ORG;
  patchMock.mockReset();
  vi.mocked(api.get).mockResolvedValue(null);
});

describe("GeneralTab rating period", () => {
  it("offers 30, 60, 90 and 180 days and saves the choice", async () => {
    patchMock.mockResolvedValue({ ...ORG, rating_window_days: 30 });
    renderWithAppProviders(<AdviceTab />);

    const select = screen.getByLabelText("Rating period") as HTMLSelectElement;
    expect([...select.options].map((o) => o.value)).toEqual(["30", "60", "90", "180"]);
    expect(select.value).toBe("90");

    fireEvent.change(select, { target: { value: "30" } });
    await waitFor(() =>
      expect(patchMock).toHaveBeenCalledWith("/organizations/current", { name: "Org", rating_window_days: 30 }),
    );
  });
});

describe("GeneralTab messages before a stricter policy", () => {
  it("offers 10, 25, 50 and 100 and saves the choice", async () => {
    patchMock.mockResolvedValue({ ...ORG, min_messages_to_enforce: 10 });
    renderWithAppProviders(<AdviceTab />);

    const select = screen.getByLabelText("Messages before a stricter policy") as HTMLSelectElement;
    expect([...select.options].map((o) => o.value)).toEqual(["10", "25", "50", "100"]);
    expect(select.value).toBe("50");

    fireEvent.change(select, { target: { value: "10" } });
    await waitFor(() =>
      expect(patchMock).toHaveBeenCalledWith("/organizations/current", { name: "Org", min_messages_to_enforce: 10 }),
    );
  });
});

describe("GeneralTab Ask AI", () => {
  it("is off until turned on, and saves the choice", async () => {
    patchMock.mockResolvedValue({ ...ORG, ask_ai_enabled: true });
    renderWithAppProviders(<AdviceTab />);

    const box = screen.getByLabelText("Show Ask AI buttons for this organization") as HTMLInputElement;
    expect(box.checked).toBe(false);
    fireEvent.click(box);
    await waitFor(() =>
      expect(patchMock).toHaveBeenCalledWith("/organizations/current", { name: "Org", ask_ai_enabled: true }),
    );
  });
});

describe("GeneralTab mailbox and hosted sections", () => {
  it("asks to verify a domain before showing the mailbox forms", async () => {
    vi.mocked(api.get).mockImplementation(async (url: string) => (url === "/domains" ? [] : null));
    renderWithAppProviders(<GeneralTab />);
    expect(await screen.findByText(/Verify a domain first/)).toBeInTheDocument();
    expect(screen.queryByPlaceholderText("imap.example.com")).not.toBeInTheDocument();
  });

  it("has no hosted mailbox on/off switch, even for a Microsoft organization", async () => {
    outletOrg = { ...ORG, entra_tenant_id: "tenant-1" };
    vi.mocked(api.get).mockImplementation(async (url: string) => (url === "/onboarding/status" ? { hosted_mailbox_ready: true } : null));
    renderWithAppProviders(<GeneralTab />);
    expect(await screen.findByText(/as well as or instead of your own mailbox/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "On" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Off" })).not.toBeInTheDocument();
  });

  it("says so when the server offers no hosted reporting addresses", async () => {
    vi.mocked(api.get).mockImplementation(async (url: string) => (url === "/onboarding/status" ? { hosted_mailbox_ready: false } : null));
    renderWithAppProviders(<GeneralTab />);
    expect(await screen.findByText(/doesn't offer hosted reporting addresses/)).toBeInTheDocument();
  });
});
