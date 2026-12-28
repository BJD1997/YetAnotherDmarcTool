import { fireEvent, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { renderWithAppProviders } from "../../test/render";
import type { AdminAccounts as Data } from "../../hooks/useAdminAccounts";
import AdminAccounts from "./AdminAccounts";

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), delete: vi.fn() }));
vi.mock("../../api/client", async (original) => ({ ...(await original<typeof import("../../api/client")>()), api }));
const auth = vi.hoisted(() => ({ admin: { email: "me@x.test", auth_type: "local" } }));
vi.mock("../../auth/AdminAuthContext", () => ({ useAdminAuth: () => auth }));
const passkeys = vi.hoisted(() => ({ confirmWithPasskey: vi.fn() }));
vi.mock("../../api/passkeys", async (original) => ({
  ...(await original<typeof import("../../api/passkeys")>()), ...passkeys, browserHasPasskeys: () => true,
}));

const account = { created_at: "2026-12-01T00:00:00Z", is_you: false, ready: true, has_passkey: false };
function answer(over: Partial<Data> = {}) {
  const data: Data = {
    unlock_with: { password: true, passkey: false }, unlocked_until: "2099-01-01T00:00:00+00:00",
    accounts: [{ ...account, id: "1", email: "me@x.test", is_you: true }, { ...account, id: "2", email: "other@x.test" }], ...over,
  };
  api.get.mockImplementation(async (path: string) => (path === "/admin/accounts" ? data : { available: true, passkeys: [] }));
}

describe("AdminAccounts", () => {
  beforeEach(() => { vi.clearAllMocks(); auth.admin = { email: "me@x.test", auth_type: "local" }; });

  it("adds an admin and shows the link", async () => {
    answer();
    api.post.mockResolvedValue({ email: "new@x.test", setup_link: "https://x/admin/set-password?token=abc" });
    renderWithAppProviders(<AdminAccounts />);
    fireEvent.change(await screen.findByLabelText("Email address of the new admin"), { target: { value: "new@x.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Add admin" }));
    expect(await screen.findByText("https://x/admin/set-password?token=abc")).toBeInTheDocument();
    expect(api.post).toHaveBeenCalledWith("/admin/accounts", { email: "new@x.test" });
  });

  it("asks before removing, and never offers it for your own account", async () => {
    answer();
    renderWithAppProviders(<AdminAccounts />);
    fireEvent.click(await screen.findByRole("button", { name: "Remove other@x.test" }));
    expect(api.delete).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "Remove me@x.test" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Remove account" }));
    await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/admin/accounts/2"));
  });

  it("unlocks with only the passkey when that's required", async () => {
    answer({ unlocked_until: null, unlock_with: { password: false, passkey: true } });
    renderWithAppProviders(<AdminAccounts />);
    fireEvent.click(await screen.findByRole("button", { name: "Confirm with passkey" }));
    await waitFor(() => expect(passkeys.confirmWithPasskey).toHaveBeenCalled());
    expect(screen.queryByLabelText("Authenticator code")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add admin" })).toBeDisabled();
  });

  it("locks again when asked", async () => {
    answer();
    renderWithAppProviders(<AdminAccounts />);
    fireEvent.click(await screen.findByRole("button", { name: "Lock now" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/admin/confirm/end"));
  });

  it("has no own account for someone from the operator organization", async () => {
    auth.admin = { email: "op@x.test", auth_type: "operator_org" };
    answer({ unlocked_until: null, unlock_with: { password: false, passkey: false } });
    renderWithAppProviders(<AdminAccounts />);
    expect(await screen.findByText(/You can look, but not change/)).toBeInTheDocument();
    expect(screen.queryByText("Your account")).not.toBeInTheDocument();
  });
});
