import { describe, expect, it } from "vitest";

import { csvCell } from "./Overview";

describe("csvCell", () => {
  it("quotes text and defuses formulas", () => {
    expect(csvCell("=HYPERLINK(\"x\")")).toBe(`"'=HYPERLINK(""x"")"`);
    expect(csvCell("-1+2")).toBe(`"'-1+2"`);
    expect(csvCell("@SUM(A1)")).toBe(`"'@SUM(A1)"`);
    expect(csvCell("2026-12-01")).toBe(`"2026-12-01"`);
  });

  it("leaves numbers and empty values bare", () => {
    expect(csvCell(42)).toBe("42");
    expect(csvCell(null)).toBe("");
  });
});
