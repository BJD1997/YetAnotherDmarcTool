import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import Tour, { tourSeen } from "./Tour";

beforeEach(() => localStorage.clear());

describe("Tour", () => {
  it("walks through the steps and is remembered once done", () => {
    const onClose = vi.fn();
    render(
      <>
        <a data-tour="domains" href="/domains">Domains</a>
        <Tour userId="u1" onClose={onClose} />
      </>,
    );
    expect(tourSeen("u1")).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Show me around" }));
    expect(screen.getByRole("heading", { name: "Domains" })).toBeInTheDocument();
    for (let i = 0; i < 3; i++) fireEvent.click(screen.getByRole("button", { name: "Next" }));
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(onClose).toHaveBeenCalled();
    expect(tourSeen("u1")).toBe(true);
    expect(tourSeen("u2")).toBe(false);
  });

  it("can be skipped, and Escape skips too", () => {
    const onClose = vi.fn();
    render(<Tour userId="u1" onClose={onClose} />);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(tourSeen("u1")).toBe(true);
  });
});
