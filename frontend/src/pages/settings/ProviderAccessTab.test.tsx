import { fireEvent, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import { renderWithAppProviders } from "../../test/render";
import ProviderAccessTab from "./ProviderAccessTab";

let user: object = { visiting: null };
vi.mock("../../auth/AuthContext", () => ({ useAuth: () => ({ user }) }));

const event = {
  id: "e", created_at: "2026-12-28T08:00:00Z", customer: "Bakery", email: "jan@example.com", kind: "change",
  action: "Added a domain", subject: "bakery.example.com", details: "name", result: "ok", ip_address: "192.0.2.1",
};

beforeEach(() => {
  vi.restoreAllMocks();
  user = { visiting: null };
  vi.spyOn(api, "get").mockImplementation(async (path: string) =>
    (path.startsWith("/msp/access/log")
      ? { events: [event], has_more: false }
      : { access: "ask", visits: [], requests: [{ id: "r", email: "jan@example.com", msp_name: "Our MSP", reason: "DKIM fails", created_at: event.created_at }] }) as never,
  );
});

it("answers a request, changes the choice and filters the log", async () => {
  const post = vi.spyOn(api, "post").mockResolvedValue(undefined);
  const put = vi.spyOn(api, "put").mockResolvedValue(undefined);
  renderWithAppProviders(<ProviderAccessTab />);
  expect(await screen.findByText("DKIM fails")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  await waitFor(() => expect(post).toHaveBeenCalledWith("/msp/requests/r/decide", { approve: true }));
  fireEvent.click(screen.getByRole("radio", { name: /Not at all/ }));
  await waitFor(() => expect(put).toHaveBeenCalledWith("/msp/access", { access: "off" }));

  expect(await screen.findByText("bakery.example.com")).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Type"), { target: { value: "view" } });
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/msp/access/log?kind=view"));
  expect(screen.getByText("Download CSV").getAttribute("href")).toBe("/api/msp/access/log/export?kind=view");
});

it("is read-only for a visitor", async () => {
  user = { visiting: { name: "Bakery", role: "engineer" } };
  renderWithAppProviders(<ProviderAccessTab />);
  expect(((await screen.findByRole("radio", { name: /Always/ })) as HTMLInputElement).disabled).toBe(true);
  expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
});
