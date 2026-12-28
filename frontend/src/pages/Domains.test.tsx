import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import Domains from "./Domains";
import { useDeleteDomain, useDomains, useRankedDomains, useUpdateDomain, useVerifyDomain } from "../hooks/useDomains";

vi.mock("../auth/AuthContext", () => ({
  useAuth: () => ({ user: { role: "org_admin" } }),
}));
vi.mock("../hooks/useDomains", () => ({
  useDomains: vi.fn(),
  useDomainUsage: vi.fn(() => ({ data: undefined })),
  useRankedDomains: vi.fn(),
  useVerifyDomain: vi.fn(),
  useDeleteDomain: vi.fn(),
  useUpdateDomain: vi.fn(),
}));

const domainsMock = vi.mocked(useDomains);
const rankedMock = vi.mocked(useRankedDomains);

describe("Domains page", () => {
  beforeEach(() => {
    rankedMock.mockReturnValue({ data: [] } as unknown as ReturnType<typeof useRankedDomains>);
  });

  it("shows the empty state and management path when no domains exist", () => {
    domainsMock.mockReturnValue({ data: [], isLoading: false } as unknown as ReturnType<typeof useDomains>);
    render(<MemoryRouter><Domains /></MemoryRouter>);

    expect(screen.getByText(/No domains yet/)).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: /Add domain/i })).not.toHaveLength(0);
  });

  it("preserves the loading state supplied by the resource hook", () => {
    domainsMock.mockReturnValue({ data: undefined, isLoading: true } as ReturnType<typeof useDomains>);
    render(<MemoryRouter><Domains /></MemoryRouter>);

    expect(screen.getByText("Loading…")).toBeInTheDocument();
  });

  function renderDomain(is_active: boolean, extra: object = {}) {
    const remove = vi.fn();
    const idle = { mutate: vi.fn(), isPending: false };
    vi.mocked(useDeleteDomain).mockReturnValue({ ...idle, mutate: remove } as unknown as ReturnType<typeof useDeleteDomain>);
    vi.mocked(useUpdateDomain).mockReturnValue(idle as unknown as ReturnType<typeof useUpdateDomain>);
    vi.mocked(useVerifyDomain).mockReturnValue(idle as unknown as ReturnType<typeof useVerifyDomain>);
    const domain = { id: "d1", name: "old.example", parent_domain_id: null, is_active, verification_status: "verified", mail_profile: "sends_mail", ...extra };
    domainsMock.mockReturnValue({ data: [domain], isLoading: false } as unknown as ReturnType<typeof useDomains>);
    render(<MemoryRouter><Domains /></MemoryRouter>);
    fireEvent.click(screen.getByTitle("Actions"));
    return remove;
  }

  it("deletes an archived domain with its reports once its name is typed", () => {
    const remove = renderDomain(false);
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    const confirm = screen.getByRole("button", { name: "Confirm delete" });
    expect(confirm).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Domain name to confirm"), { target: { value: "old.example" } });
    fireEvent.click(confirm);
    expect(remove).toHaveBeenCalledWith({ withReports: true });
  });

  it("marks a domain added without verification and still says how to verify it", () => {
    renderDomain(true, { added_without_verification: true });
    expect(screen.getByText("added without verification")).toBeInTheDocument();
    expect(screen.queryByText("verified")).toBeNull();
    expect(screen.getByRole("button", { name: /How to verify/ })).toBeInTheDocument();
  });

  it("offers no delete with reports for a domain that isn't archived", () => {
    renderDomain(true);
    expect(screen.getByRole("button", { name: "Remove" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
  });
});
