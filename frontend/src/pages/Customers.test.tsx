import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, expect, it, vi } from "vitest";
import { api } from "../api/client";
import VisitBanner from "../components/VisitBanner";
import Customers from "./Customers";

let user: object = {};
vi.mock("../auth/AuthContext", () => ({ useAuth: () => ({ user }) }));

function show(page: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>{page}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.restoreAllMocks();
  vi.stubGlobal("location", { ...window.location, assign: vi.fn() });
});

it("opens a customer that allows it and says when one doesn't", async () => {
  vi.spyOn(api, "get").mockResolvedValue([
    { id: "a", name: "Bakery", access: true },
    { id: "b", name: "Florist", access: false },
  ]);
  const post = vi.spyOn(api, "post").mockResolvedValue(undefined);
  show(<Customers />);
  fireEvent.click(await screen.findByRole("button", { name: "Open Bakery" }));
  await waitFor(() => expect(window.location.assign).toHaveBeenCalledWith("/"));
  expect(post).toHaveBeenCalledWith("/msp/customers/a/open");
  expect(screen.queryByRole("button", { name: "Open Florist" })).toBeNull();
  expect(screen.getByText("Access is off")).toBeTruthy();
});

it("shows the banner only during a visit, and leaves", async () => {
  user = { email: "jan@example.com", display_name: "Jan", visiting: { name: "Bakery", role: "viewer" } };
  const post = vi.spyOn(api, "post").mockResolvedValue(undefined);
  show(<VisitBanner />);
  expect(screen.getByRole("status").textContent).toContain("Viewing Bakery as Jan (MSP), read-only");
  fireEvent.click(screen.getByRole("button", { name: "Leave" }));
  await waitFor(() => expect(post).toHaveBeenCalledWith("/msp/leave"));
});

it("has no banner in your own organization", () => {
  user = { email: "jan@example.com", display_name: "Jan", visiting: null };
  show(<VisitBanner />);
  expect(screen.queryByRole("status")).toBeNull();
});
