import { afterEach, beforeEach, expect, it, vi } from "vitest";

const assign = vi.fn();
const fetchMock = vi.fn();
let client: typeof import("./client");

const answer = (status: number, body?: unknown) => new Response(body ? JSON.stringify(body) : null, { status });
const sent = (call: number) => new Headers(fetchMock.mock.calls[call][1].headers).get("X-Organization");

beforeEach(async () => {
  vi.resetModules();
  client = await import("./client");
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("location", { ...window.location, assign });
});
afterEach(() => {
  vi.unstubAllGlobals();
  fetchMock.mockReset();
  assign.mockReset();
});

it("tells the server which organization the page shows, except when asking who we are", async () => {
  client.setShownOrganization("org-1");
  fetchMock.mockImplementation(async () => answer(204));
  await client.api.patch("/organizations/current", {});
  await client.api.get("/auth/me");
  expect(sent(0)).toBe("org-1");
  expect(sent(1)).toBeNull();
});

it("reloads when another tab changed the organization", async () => {
  client.setShownOrganization("org-1");
  client.setShownOrganization("org-2");
  expect(assign).toHaveBeenCalledWith("/");

  assign.mockReset();
  fetchMock.mockResolvedValue(answer(409, { detail: "this page shows another organization than the one you have open: reload it" }));
  void client.api.get("/domains");
  await vi.waitFor(() => expect(assign).toHaveBeenCalledWith("/"));
});

it("goes back to the customers when the visit has ended", async () => {
  fetchMock
    .mockResolvedValueOnce(answer(409, { detail: "your visit to this organization has ended" }))
    .mockResolvedValueOnce(answer(204));
  void client.api.get("/domains");
  await vi.waitFor(() => expect(assign).toHaveBeenCalledWith("/customers?ended=1"));
  expect(fetchMock.mock.calls[1][0]).toBe("/api/msp/leave");
});

it("still reports other conflicts", async () => {
  fetchMock.mockResolvedValue(answer(409, { detail: "already there" }));
  await expect(client.api.post("/domains", {})).rejects.toThrow("already there");
});
