import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { renderWithAppProviders } from "../../test/render";
import PasskeySignInButton from "./PasskeySignInButton";
import PasskeysSection from "./PasskeysSection";

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }));
vi.mock("../../api/client", async (original) => ({ ...(await original<typeof import("../../api/client")>()), api }));

const bytes = (...values: number[]) => new Uint8Array(values).buffer;
const credentials = { create: vi.fn(), get: vi.fn() };

describe("passkeys", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubGlobal("PublicKeyCredential", class {});
    Object.defineProperty(navigator, "credentials", { value: credentials, configurable: true });
  });
  afterEach(() => vi.unstubAllGlobals());

  it("adds one: password first, then what the browser answers", async () => {
    api.get.mockResolvedValue({ available: true, passkeys: [] });
    api.post.mockResolvedValueOnce({ challenge: "-_8", user: { id: "AQI", name: "a", displayName: "a" }, excludeCredentials: [] }).mockResolvedValue({});
    credentials.create.mockResolvedValue({
      id: "cred", rawId: bytes(251, 255), type: "public-key",
      response: { clientDataJSON: bytes(1), attestationObject: bytes(2) },
    });
    renderWithAppProviders(<PasskeysSection realm="/auth" />);
    fireEvent.click(await screen.findByRole("button", { name: "Add a passkey" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Laptop" } });
    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Continue" }));

    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(2));
    expect(api.post).toHaveBeenNthCalledWith(1, "/auth/passkeys/register-options", { current_password: "pw" });
    expect([...credentials.create.mock.calls[0][0].publicKey.challenge]).toEqual([251, 255]);
    expect(api.post.mock.calls[1][1]).toMatchObject({ name: "Laptop", credential: { id: "cred", rawId: "-_8", response: { attestationObject: "Ag" } } });
  });

  it("removes one with the password", async () => {
    api.get.mockResolvedValue({ available: true, passkeys: [{ id: "p1", name: "Phone", created_at: "2026-12-28T00:00:00Z", last_used_at: null }] });
    api.post.mockResolvedValue(undefined);
    renderWithAppProviders(<PasskeysSection realm="/admin" />);
    fireEvent.click(await screen.findByRole("button", { name: "Remove Phone" }));
    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Remove passkey" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/admin/passkeys/p1/remove", { current_password: "pw" }));
  });

  it("says something useful when the browser's prompt is closed", async () => {
    api.get.mockResolvedValue({ passkeys_enabled: true });
    api.post.mockResolvedValue({ challenge: "AA" });
    credentials.get.mockRejectedValue(new DOMException("x", "NotAllowedError"));
    const onSignedIn = vi.fn();
    renderWithAppProviders(<PasskeySignInButton realm="/auth" onSignedIn={onSignedIn} />);
    fireEvent.click(await screen.findByRole("button", { name: "Sign in with a passkey" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("No passkey was used");
    expect(onSignedIn).not.toHaveBeenCalled();
  });

  it("isn't offered when the server can't do it", async () => {
    api.get.mockResolvedValue({ passkeys_enabled: false });
    renderWithAppProviders(<PasskeySignInButton realm="/auth" onSignedIn={vi.fn()} />);
    await waitFor(() => expect(api.get).toHaveBeenCalled());
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});
