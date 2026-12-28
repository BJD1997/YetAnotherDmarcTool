import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { goTo } from "../api/goTo";
import RequireAdminAuth from "./RequireAdminAuth";
import RequireAuth from "./RequireAuth";

vi.mock("../api/goTo", () => ({ goTo: vi.fn() }));
vi.mock("../auth/AuthContext", () => ({ useAuth: () => ({ user: null, isLoading: false }) }));
vi.mock("../auth/AdminAuthContext", () => ({ useAdminAuth: () => ({ admin: null, isLoading: false }) }));

describe("without a session", () => {
  it.each([[RequireAuth, "/login"], [RequireAdminAuth, "/admin/login"]])("goes to the sign-in page", async (Gate, path) => {
    render(<Gate><p>secret</p></Gate>);
    await waitFor(() => expect(goTo).toHaveBeenCalledWith(path));
    expect(screen.queryByText("secret")).not.toBeInTheDocument();
  });
});
