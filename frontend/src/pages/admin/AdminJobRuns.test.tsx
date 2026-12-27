import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi, beforeEach } from "vitest";

import { api } from "../../api/client";
import { renderWithAppProviders } from "../../test/render";
import AdminJobRuns from "./AdminJobRuns";

vi.mock("../../api/client", () => ({ api: { get: vi.fn() } }));
const getMock = vi.mocked(api.get);
beforeEach(() => {
  // Note: must be a block body, not `() => getMock.mockReset()` — mockReset()
  // returns the mock itself, and Vitest treats a function returned from
  // beforeEach as an implicit afterEach cleanup, which would then invoke
  // this mock a second time with no arguments after the test runs.
  getMock.mockReset();
});

const NO_SWEEPS = { dns_seconds_24h: 0, slow_threshold_hours: 6, slow: false, organizations: [] };

describe("AdminJobRuns", () => {
  it("has no Show-last dropdown and shows Load more when has_more is true", async () => {
    getMock.mockImplementation(async (url: string) => {
      if (url.includes("/admin/sweeps")) return NO_SWEEPS;
      if (url.includes("job-runs/summary")) return { last_failure: null, success_rate_pct_24h: null, latest_mailbox_poll_at: null, reports_processed_today: 0 };
      if (url.includes("/admin/organizations/names")) return [];
      return {
        job_runs: [{ id: "run-1", job_type: "mailbox_poll", organization_id: null, domain_id: null, status: "success", started_at: "2026-01-01T00:00:00Z", finished_at: null, error_message: null, stats: null }],
        has_more: true,
      };
    });

    renderWithAppProviders(<AdminJobRuns />);

    // "mailbox_poll" alone is ambiguous while the job-runs query is still
    // loading -- the same string is also a static option in the job-type
    // filter -- so wait on "Load more", which only renders once the
    // job-runs page has actually loaded with has_more: true.
    await waitFor(() => expect(screen.getByText("Load more")).toBeInTheDocument());
    expect(screen.queryByText("Show last")).not.toBeInTheDocument();
    expect(screen.getAllByText("mailbox_poll").length).toBeGreaterThan(0);
  });

  it("shows more than 50 organizations in the filter dropdown (regression: was capped at the first paginated page)", async () => {
    const orgNames = Array.from({ length: 75 }, (_, i) => ({ id: `org-${i}`, name: `Org ${i}` }));
    getMock.mockImplementation(async (url: string) => {
      if (url.includes("/admin/sweeps")) return NO_SWEEPS;
      if (url.includes("job-runs/summary")) return { last_failure: null, success_rate_pct_24h: null, latest_mailbox_poll_at: null, reports_processed_today: 0 };
      if (url.includes("/admin/organizations/names")) return orgNames;
      return { job_runs: [], has_more: false };
    });

    renderWithAppProviders(<AdminJobRuns />);

    await waitFor(() => expect(screen.getByText("Org 74")).toBeInTheDocument());
    const orgOptions = screen.getAllByRole("option").filter((o) => o.textContent?.startsWith("Org "));
    expect(orgOptions.length).toBe(75);
  });

  it("clicking Load more fetches a second page with the correct before_id", async () => {
    getMock.mockImplementation(async (url: string) => {
      if (url.includes("/admin/sweeps")) return NO_SWEEPS;
      if (url.includes("job-runs/summary")) return { last_failure: null, success_rate_pct_24h: null, latest_mailbox_poll_at: null, reports_processed_today: 0 };
      if (url.includes("/admin/organizations/names")) return [];
      if (url.includes("before_id=run-1")) {
        return {
          job_runs: [{ id: "run-2", job_type: "dns_check", organization_id: null, domain_id: null, status: "success", started_at: "2026-01-01T00:00:00Z", finished_at: null, error_message: null, stats: null }],
          has_more: false,
        };
      }
      return {
        job_runs: [{ id: "run-1", job_type: "mailbox_poll", organization_id: null, domain_id: null, status: "success", started_at: "2026-01-02T00:00:00Z", finished_at: null, error_message: null, stats: null }],
        has_more: true,
      };
    });

    renderWithAppProviders(<AdminJobRuns />);

    await waitFor(() => expect(screen.getByText("Load more")).toBeInTheDocument());
    fireEvent.click(screen.getByText("Load more"));

    await waitFor(() => expect(screen.queryByText("Load more")).not.toBeInTheDocument());
    expect(getMock).toHaveBeenCalledWith(expect.stringContaining("before_id=run-1"));
  });
});

describe("AdminJobRuns outage handling", () => {
  const failure = (id: string, startedAt: string, org = "org-1") => ({
    id, job_type: "mailbox_poll", organization_id: org, domain_id: null, status: "failure", started_at: startedAt,
    finished_at: null, error_message: "Microsoft 365 didn't respond (HTTP 502) after 3 retries", stats: null,
  });

  it("folds a run of failures into one row that can be expanded", async () => {
    getMock.mockImplementation(async (url: string) => {
      if (url.includes("/admin/sweeps")) return NO_SWEEPS;
      if (url.includes("job-runs/summary")) return { last_failure: null, success_rate_pct_24h: null, latest_mailbox_poll_at: null, reports_processed_today: 0 };
      if (url.includes("/admin/organizations/names")) return [{ id: "org-1", name: "Acme" }];
      return {
        job_runs: [
          { ...failure("ok", "2026-11-13T09:00:00Z"), status: "success", error_message: null },
          failure("f3", "2026-11-13T08:00:00Z"),
          failure("f2", "2026-11-13T07:00:00Z"),
          failure("f1", "2026-11-13T06:00:00Z"),
        ],
        has_more: false,
      };
    });

    renderWithAppProviders(<AdminJobRuns />);

    await waitFor(() => expect(screen.getByText("failure ×3")).toBeInTheDocument());
    expect(screen.getAllByText(/Microsoft 365 didn't respond/)).toHaveLength(1);
    fireEvent.click(screen.getByText("Show all 3 runs"));
    expect(screen.getAllByText(/Microsoft 365 didn't respond/)).toHaveLength(4);
  });

  it("stops showing the last failure as critical once a later run succeeded", async () => {
    getMock.mockImplementation(async (url: string) => {
      if (url.includes("/admin/sweeps")) return NO_SWEEPS;
      if (url.includes("job-runs/summary"))
        return {
          last_failure: { job_type: "mailbox_poll", organization_id: null, started_at: "2026-11-13T08:00:00Z", error_message: "down", recovered: true },
          success_rate_pct_24h: 100, latest_mailbox_poll_at: null, reports_processed_today: 0,
        };
      if (url.includes("/admin/organizations/names")) return [];
      return { job_runs: [], has_more: false };
    });

    renderWithAppProviders(<AdminJobRuns />);

    await waitFor(() => expect(screen.getByText("Last failure (recovered)")).toBeInTheDocument());
    expect(screen.getByText(/Recovered\./)).toBeInTheDocument();
  });

  it("warns when the DNS checks take too long and lists the slowest organization", async () => {
    getMock.mockImplementation(async (url: string) => {
      if (url.includes("/admin/sweeps"))
        return {
          dns_seconds_24h: 7 * 3600,
          slow_threshold_hours: 6,
          slow: true,
          organizations: [
            {
              id: "org-1",
              name: "Big MSP",
              dns_sweep_stats: { domains: 42, seconds: 190, failed: 2, timed_out: 2, deferred: 5, finished_at: "2026-01-01T00:00:00Z" },
              verify_sweep_stats: null,
              limits: { max_domains: null, max_pending_domains: null, sweep_budget_minutes: null, effective: { max_domains: 250, max_pending_domains: 25, sweep_budget_minutes: 30 } },
            },
          ],
        };
      if (url.includes("job-runs/summary")) return { last_failure: null, success_rate_pct_24h: null, latest_mailbox_poll_at: null, reports_processed_today: 0 };
      if (url.includes("/admin/organizations/names")) return [];
      return { job_runs: [], has_more: false };
    });

    renderWithAppProviders(<AdminJobRuns />);

    await waitFor(() => expect(screen.getByText(/ran more than 6 hours/)).toBeInTheDocument());
    expect(screen.getByText("Big MSP")).toBeInTheDocument();
    expect(screen.getByText("42 domains in 3 min 10 s, 2 timed out, 5 left for the next run")).toBeInTheDocument();
  });
});
