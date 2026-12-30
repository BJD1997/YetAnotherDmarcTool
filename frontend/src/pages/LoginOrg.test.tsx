import { fireEvent, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Route, Routes } from "react-router-dom";
import { api } from "../api/client";
import { goTo } from "../api/goTo";
import { renderWithAppProviders } from "../test/render";
import LoginOrg from "./LoginOrg";

vi.mock("../api/client", () => ({ api: { get: vi.fn() } }));
vi.mock("../api/goTo", () => ({ goTo: vi.fn() }));
const auth = { user: null as object | null, isLoading: false };
vi.mock("../auth/AuthContext", () => ({ useAuth: () => auth }));
const getMock = vi.mocked(api.get);

function renderAt(route: string) {
  renderWithAppProviders(
    <Routes>
      <Route path="/login/:slug" element={<LoginOrg />} />
    </Routes>,
    { route },
  );
}

beforeEach(() => {
  auth.user = null;
  getMock.mockReset().mockResolvedValue({ url: "/api/auth/oidc/start?org=acme" });
});

describe("LoginOrg", () => {
  it("waits for a click before going to the provider", async () => {
    const assign = vi.fn();
    vi.stubGlobal("location", { ...window.location, assign });
    renderAt("/login/acme");
    const button = await screen.findByRole("button", { name: "Continue" });
    await vi.waitFor(() => expect(button).toBeEnabled());
    expect(assign).not.toHaveBeenCalled();
    fireEvent.click(button);
    expect(assign).toHaveBeenCalledWith("/api/auth/oidc/start?org=acme");
    vi.unstubAllGlobals();
  });

  it("keeps a signed-in session instead of starting a new sign-in", async () => {
    auth.user = { email: "me@test.example" };
    renderAt("/login/acme");
    await vi.waitFor(() => expect(goTo).toHaveBeenCalledWith("/"));
  });
});
