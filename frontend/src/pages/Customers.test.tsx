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
    { id: "a", name: "Bakery", access: "always", request: null },
    { id: "b", name: "Florist", access: "off", request: null },
  ]);
  const post = vi.spyOn(api, "post").mockResolvedValue(undefined);
  show(<Customers />);
  fireEvent.click(await screen.findByRole("button", { name: "Open Bakery" }));
  await waitFor(() => expect(window.location.assign).toHaveBeenCalledWith("/"));
  expect(post).toHaveBeenCalledWith("/msp/customers/a/open");
  expect(screen.queryByRole("button", { name: "Open Florist" })).toBeNull();
  expect(screen.getByText("Access is off")).toBeTruthy();
});

it("asks first when the customer approves each visit", async () => {
  const customer = { id: "a", name: "Bakery", access: "ask", request: null as string | null };
  vi.spyOn(api, "get").mockImplementation(async () => [{ ...customer }]);
  const post = vi.spyOn(api, "post").mockImplementation(async () => { customer.request = "waiting"; });
  show(<Customers />);
  fireEvent.click(await screen.findByRole("button", { name: "Ask Bakery for access" }));
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "DKIM fails" } });
  fireEvent.click(screen.getByRole("button", { name: "Send" }));
  expect(await screen.findByText("Waiting for approval")).toBeTruthy();
  expect(post).toHaveBeenCalledWith("/msp/customers/a/request", { reason: "DKIM fails" });
  expect(screen.queryByRole("button", { name: "Open Bakery" })).toBeNull();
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

it("lets an MSP admin turn a customer's DNS verification off and on", async () => {
  user = { msp_role: "admin" };
  const customer = { id: "a", name: "Bakery", access: "always", request: null, verification_off_until: null as string | null };
  vi.spyOn(api, "get").mockImplementation(async () => [{ ...customer }]);
  const put = vi.spyOn(api, "put").mockImplementation(async () => { customer.verification_off_until = "2027-01-11T12:00:00Z"; });
  show(<Customers />);
  fireEvent.click(await screen.findByRole("button", { name: "DNS verification for Bakery" }));
  expect(screen.queryByRole("button", { name: "Turn back on now" })).toBeNull();
  fireEvent.change(screen.getByLabelText("Turn off for"), { target: { value: "14" } });
  fireEvent.click(screen.getByRole("button", { name: "Turn off" }));
  expect(await screen.findByText(/DNS verification off until/)).toBeTruthy();
  expect(put).toHaveBeenCalledWith("/msp/customers/a/verification", { off_for_days: 14 });
  fireEvent.click(screen.getByRole("button", { name: "DNS verification for Bakery" }));
  expect(screen.getByRole("button", { name: "Change end date" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Turn back on now" }));
  await waitFor(() => expect(put).toHaveBeenLastCalledWith("/msp/customers/a/verification", { off_for_days: null }));
});

it("shows engineers no DNS verification switch", async () => {
  user = { msp_role: "engineer" };
  vi.spyOn(api, "get").mockResolvedValue([{ id: "a", name: "Bakery", access: "always", request: null }]);
  show(<Customers />);
  await screen.findByRole("button", { name: "Open Bakery" });
  expect(screen.queryByRole("button", { name: /DNS verification/ })).toBeNull();
});
