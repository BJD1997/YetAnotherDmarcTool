import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import DomainDetailLayout from "./DomainDetailLayout";

const ID = "11111111-1111-4111-8111-111111111111";

vi.mock("../../hooks/useDomains", () => ({
  useDomain: () => ({ data: { id: ID, name: "one.example", verification_status: "verified" }, isError: false }),
}));

function open(page: string) {
  render(
    <MemoryRouter initialEntries={[`/domains/${ID}${page}`]}>
      <Routes>
        <Route path="/domains/:domainId/*" element={<DomainDetailLayout />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe("domain page tabs", () => {
  it("has five tabs and no second row on a tab with one page", () => {
    open("/senders");
    const tabs = screen.getByRole("navigation", { name: "Domain" });
    expect([...tabs.querySelectorAll("a")].map((a) => a.textContent)).toEqual(["Overview", "ProtectionPreview", "Senders", "DNS", "Reports"]);
    expect(screen.getByRole("link", { name: "Senders" })).toHaveAttribute("aria-current", "page");
    expect(screen.queryByRole("navigation", { name: "Senders" })).toBeNull();
  });

  it("keeps Inbound under DNS", () => {
    open("/inbound");
    expect(screen.getByRole("link", { name: "DNS" })).toHaveAttribute("aria-current", "page");
    const pages = screen.getByRole("navigation", { name: "DNS" });
    expect([...pages.querySelectorAll("a")].map((a) => a.textContent)).toEqual(["Checks", "Inbound"]);
    expect(screen.getByRole("link", { name: "Inbound" })).toHaveAttribute("aria-current", "page");
  });
});
