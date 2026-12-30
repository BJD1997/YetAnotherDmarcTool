import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { renderWithAppProviders } from "../../test/render";
import type { ServerSettingField, ServerSettings } from "../../hooks/useServerSettings";
import AdminServerSettings from "./AdminServerSettings";

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn() }));
vi.mock("../../api/client", async (original) => ({ ...(await original<typeof import("../../api/client")>()), api }));

function field(key: string, over: Partial<ServerSettingField> = {}): ServerSettingField {
  return { key, env_name: key.toUpperCase(), kind: "text", options: null, secret: false, value: null, is_set: false, source: "default", ...over };
}

function settings(over: Partial<ServerSettings> = {}): ServerSettings {
  return {
    locked: false, unlock_with: { password: true, passkey: false }, unlocked_until: "2099-01-01T00:00:00+00:00", wizard_done: false,
    redirect_uris: { entra_mail: "https://x/api/admin/entra/consent-callback", entra_sso: "https://x/api/auth/callback", google_sso: "https://x/api/auth/google/callback" },
    sections: [
      { id: "cloudflare", testable: true, fields: [
        field("cloudflare_zone_id", { value: "zone", is_set: true, source: "environment" }),
        field("cloudflare_api_token", { secret: true, is_set: true, source: "saved" }),
      ] },
      { id: "report_mailbox", testable: true, fields: [
        field("hosted_reports_source", { kind: "choice", options: ["microsoft", "imap", "google"], value: "microsoft", is_set: true }),
        field("hosted_reports_tenant_id"), field("hosted_reports_imap_host"),
      ] },
    ],
    changes: [], ...over,
  };
}

const card = async (name: string) => within(await screen.findByRole("form", { name }));

describe("AdminServerSettings", () => {
  beforeEach(() => { vi.clearAllMocks(); });

  it("asks for password and code before anything can be changed", async () => {
    api.get.mockResolvedValue(settings({ unlocked_until: null }));
    api.post.mockResolvedValue({});
    renderWithAppProviders(<AdminServerSettings />);
    expect((await card("Cloudflare")).getByLabelText("API token")).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.change(screen.getByLabelText("Authenticator code"), { target: { value: "123456" } });
    fireEvent.click(screen.getByRole("button", { name: "Unlock" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/admin/confirm", { password: "pw", code: "123456" }));
  });

  it("sends only what was edited and doesn't show a saved secret", async () => {
    api.get.mockResolvedValue(settings());
    api.put.mockResolvedValue(settings());
    renderWithAppProviders(<AdminServerSettings />);
    const cf = await card("Cloudflare");
    expect(cf.getByLabelText("Zone ID")).toBeDisabled();
    expect(cf.getByText("CLOUDFLARE_ZONE_ID")).toBeInTheDocument();
    const token = cf.getByLabelText("API token");
    expect(token).toHaveValue("");
    expect(token).toHaveAttribute("placeholder", "Saved (not shown)");
    fireEvent.change(token, { target: { value: "new" } });
    expect(cf.getByRole("button", { name: "Test" })).toBeDisabled();
    fireEvent.click(cf.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.put).toHaveBeenCalledWith("/admin/server-settings/cloudflare", { values: { cloudflare_api_token: "new" } }));
    expect(await cf.findByText("Saved.")).toBeInTheDocument();
  });

  it("shows only the fields of the chosen mailbox type", async () => {
    api.get.mockResolvedValue(settings());
    renderWithAppProviders(<AdminServerSettings />);
    const mailbox = await card("Report mailbox");
    expect(mailbox.getByLabelText("Microsoft tenant")).toBeInTheDocument();
    fireEvent.change(mailbox.getByLabelText("Mailbox type"), { target: { value: "imap" } });
    expect(mailbox.queryByLabelText("Microsoft tenant")).not.toBeInTheDocument();
    expect(mailbox.getByLabelText("IMAP server")).toBeInTheDocument();
  });

  it("asks for the IMAP password again when the server changes", async () => {
    api.get.mockResolvedValue(settings({ sections: [{ id: "report_mailbox", testable: true, fields: [
      field("hosted_reports_source", { value: "imap", is_set: true }),
      field("hosted_reports_imap_host", { value: "imap.example.com", is_set: true, source: "saved" }),
      field("hosted_reports_imap_password", { secret: true, is_set: true, source: "saved" }),
    ] }] }));
    renderWithAppProviders(<AdminServerSettings />);
    const mailbox = await card("Report mailbox");
    expect(mailbox.getByLabelText("Password")).toHaveAttribute("placeholder", "Saved (not shown)");
    fireEvent.change(mailbox.getByLabelText("IMAP server"), { target: { value: "imap.other.example" } });
    expect(mailbox.getByLabelText("Password")).toHaveAttribute("placeholder", "Enter it again");
  });

  it("shows each test result", async () => {
    api.get.mockResolvedValue(settings());
    api.post.mockResolvedValue({ results: [{ name: "Cloudflare", ok: false, message: "Cloudflare refused: bad token." }] });
    renderWithAppProviders(<AdminServerSettings />);
    const cf = await card("Cloudflare");
    fireEvent.click(cf.getByRole("button", { name: "Test" }));
    expect(await cf.findByText(/bad token/)).toBeInTheDocument();
  });

  it("shows the server's outgoing addresses for the Cloudflare token", async () => {
    api.get.mockResolvedValue(settings());
    api.post.mockResolvedValue({ addresses: ["203.0.113.7", "203.0.113.9"], tries: 16, may_change: true });
    renderWithAppProviders(<AdminServerSettings />);
    const cf = await card("Cloudflare");
    fireEvent.click(cf.getByRole("button", { name: "Show" }));
    expect(await cf.findByText("203.0.113.7")).toBeInTheDocument();
    expect(cf.getByText("203.0.113.9")).toBeInTheDocument();
    expect(cf.getByText(/in 16 connections.*Azure can use others too/)).toBeInTheDocument();
    expect(api.post).toHaveBeenCalledWith("/admin/server-settings/outbound-addresses");
  });

  it("says when the old FERNET_KEY can go", async () => {
    api.get.mockResolvedValue(settings({ key_rotation: { remaining: 1, unreadable: 0 } }));
    const { unmount } = renderWithAppProviders(<AdminServerSettings />);
    expect(await screen.findByText(/1 stored secret still uses an old FERNET_KEY/)).toBeInTheDocument();
    unmount();
    api.get.mockResolvedValue(settings({ key_rotation: { remaining: 0, unreadable: 0 } }));
    renderWithAppProviders(<AdminServerSettings />);
    expect(await screen.findByText(/You can remove the old key/)).toBeInTheDocument();
  });

  it("is read-only when locked", async () => {
    api.get.mockResolvedValue(settings({ locked: true }));
    renderWithAppProviders(<AdminServerSettings />);
    expect(await screen.findByText("SERVER_SETTINGS_LOCKED")).toBeInTheDocument();
    expect((await card("Cloudflare")).getByLabelText("API token")).toBeDisabled();
  });
});
