import { screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { renderWithAppProviders } from "../test/render";
import AdminShell from "./AdminShell";

type Admin = { email: string; auth_type: "local" | "operator_org"; organization_name: string | null; can_switch: boolean };
const auth = vi.hoisted(() => ({ admin: null as null | Admin }));
vi.mock("../auth/AdminAuthContext", () => ({ useAdminAuth: () => ({ admin: auth.admin }) }));
vi.mock("../api/client", () => ({ api: { post: vi.fn().mockResolvedValue(undefined) } }));
vi.mock("../hooks/useAdmin", () => ({ useAdminUpdates: () => ({ data: undefined }) }));
const serverSettings = vi.hoisted(() => ({ value: undefined as unknown }));
vi.mock("../hooks/useServerSettings", async (original) => ({
  ...(await original<typeof import("../hooks/useServerSettings")>()),
  useServerSettings: () => ({ data: serverSettings.value }),
}));
vi.mock("../hooks/useOverviewResources", () => ({ useHealth: () => ({ data: undefined }) }));

describe("AdminShell", () => {
  // The break-glass login and an organization's own sign-in can share one
  // email address, so the sidebar has to say which one is active.
  it("labels a break-glass session", () => {
    auth.admin = { email: "admin@example.com", auth_type: "local", organization_name: null, can_switch: false };
    renderWithAppProviders(<AdminShell>content</AdminShell>);

    expect(screen.getByText(/Break-glass admin login/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
  });

  it("labels an organization sign-in", () => {
    auth.admin = { email: "admin@example.com", auth_type: "operator_org", organization_name: "Ops", can_switch: false };
    renderWithAppProviders(<AdminShell>content</AdminShell>);

    expect(screen.getByText(/Your organization's sign-in/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Back to dashboard/ })).toBeInTheDocument();
  });

  it("points at the setup until something can bring in reports, and marks new changes", () => {
    localStorage.clear();
    auth.admin = { email: "admin@example.com", auth_type: "local", organization_name: null, can_switch: false };
    const field = { key: "entra_mail_client_id", is_set: false };
    const change = { changed_at: "2026-12-28T10:00:00+00:00", actor_email: "other@example.com" };
    serverSettings.value = { locked: false, wizard_done: false, sections: [{ fields: [field] }], changes: [change] };
    const { unmount } = renderWithAppProviders(<AdminShell>content</AdminShell>);
    expect(screen.getByRole("link", { name: "Set it up" })).toBeInTheDocument();
    expect(screen.getByTitle("Last changed by other@example.com")).toBeInTheDocument();
    unmount();

    serverSettings.value = { locked: false, wizard_done: false, sections: [{ fields: [{ ...field, is_set: true }] }], changes: [] };
    renderWithAppProviders(<AdminShell>content</AdminShell>);
    expect(screen.queryByRole("link", { name: "Set it up" })).not.toBeInTheDocument();
    serverSettings.value = undefined;
  });

  it("switching forgets the choice and reloads the console", async () => {
    const { api } = await import("../api/client");
    const location = { href: "/admin/job-runs" };
    vi.stubGlobal("location", location);
    auth.admin = { email: "admin@example.com", auth_type: "local", organization_name: null, can_switch: true };
    renderWithAppProviders(<AdminShell>content</AdminShell>);

    expect(screen.getByText(/Break-glass admin login/)).toBeInTheDocument();
    screen.getByRole("button", { name: "Switch" }).click();

    await vi.waitFor(() => expect(api.post).toHaveBeenCalledWith("/admin/session-choice", { choice: null }));
    await vi.waitFor(() => expect(location.href).toBe("/admin"));
    vi.unstubAllGlobals();
  });
});
