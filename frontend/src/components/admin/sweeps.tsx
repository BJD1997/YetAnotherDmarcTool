import type { SweepStats } from "../../hooks/useAdmin";

export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${Math.round(seconds)} s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ${Math.round(seconds % 60)} s`;
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

// "42 domains in 3 min 10 s, 2 timed out, 5 left for the next run"
export function sweepSummary(stats: SweepStats): string {
  const parts = [`${stats.domains} ${stats.domains === 1 ? "domain" : "domains"} in ${formatDuration(stats.seconds)}`];
  const failed = stats.failed - stats.timed_out;
  if (stats.timed_out) parts.push(`${stats.timed_out} timed out`);
  if (failed > 0) parts.push(`${failed} failed`);
  if (stats.deferred) parts.push(`${stats.deferred} left for the next run`);
  return parts.join(", ");
}

export function SweepLine({ label, stats }: { label: string; stats: SweepStats | null }) {
  return (
    <div style={{ fontSize: "0.85rem", marginTop: "0.3rem" }}>
      <span className="muted">{label}: </span>
      {stats ? (
        <>
          {sweepSummary(stats)}{" "}
          <span className="muted">({new Date(stats.finished_at).toLocaleString()})</span>
        </>
      ) : (
        <span className="muted">not run yet</span>
      )}
    </div>
  );
}
