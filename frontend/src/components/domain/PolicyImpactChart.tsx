import { useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import type { PolicyImpactDay } from "../../api/protection";

// Bottom of the stack first.
export const IMPACT_SERIES = [
  { key: "real", label: "Real senders hit", color: "var(--cat-8)" },
  { key: "forwarded", label: "Forwarded hit", color: "var(--cat-4)" },
  { key: "unexplained", label: "Unexplained hit", color: "var(--ink-muted)" },
  { key: "forged", label: "Forgeries blocked", color: "var(--cat-1)" },
] as const;

const DAY_MS = 86_400_000;
const EMPTY = { real: 0, forwarded: 0, forged: 0, unexplained: 0 };

/** One row per day of the window; days without a hit count zero. */
export function fillDays(byDay: PolicyImpactDay[], today: string, windowDays: number): PolicyImpactDay[] {
  const end = Date.parse(`${today}T00:00:00Z`);
  if (Number.isNaN(end) || windowDays < 1) return byDay;
  const known = new Map(byDay.map((d) => [d.day, d]));
  const days: PolicyImpactDay[] = [];
  for (let i = windowDays - 1; i >= 0; i--) {
    const day = new Date(end - i * DAY_MS).toISOString().slice(0, 10);
    days.push(known.get(day) ?? { day, ...EMPTY });
  }
  return days;
}

function total(d: PolicyImpactDay): number {
  return d.real + d.forwarded + d.forged + d.unexplained;
}

// Fallback size before the first measurement (and in tests, which have no
// ResizeObserver); after that the chart draws at its box's real pixel size.
const HEIGHT = 180;
const PAD = { top: 10, right: 8, bottom: 24, left: 40 };

function useBoxWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(720);
  useEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(([entry]) => {
      if (entry.contentRect.width > 0) setWidth(Math.round(entry.contentRect.width));
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  return [ref, width] as const;
}

export default function PolicyImpactChart({
  byDay,
  today,
  windowDays,
  policy,
}: {
  byDay: PolicyImpactDay[];
  today: string;
  windowDays: number;
  policy: string;
}) {
  const [tableView, setTableView] = useState(false);
  const days = useMemo(() => fillDays(byDay, today, windowDays), [byDay, today, windowDays]);
  const hitDays = days.filter((d) => total(d) > 0);

  if (hitDays.length === 0) {
    return <p className="muted protect-chart-empty">p={policy} would not have touched any message in these {windowDays} days.</p>;
  }

  return (
    <div className="protect-chart">
      <div className="chip-row" style={{ justifyContent: "space-between", marginBottom: "0.5rem" }}>
        <span className="stat-tile-label" style={{ margin: 0 }}>
          Messages per day
        </span>
        <button type="button" className="btn btn--ghost btn--sm" onClick={() => setTableView((v) => !v)}>
          {tableView ? "Show chart" : "Show table"}
        </button>
      </div>
      {tableView ? <ImpactTable days={hitDays} /> : <ImpactSvg days={days} policy={policy} />}
    </div>
  );
}

function ImpactTable({ days }: { days: PolicyImpactDay[] }) {
  return (
    <div className="table-wrap protect-chart-table">
      <table className="table table--sticky-head">
        <thead>
          <tr>
            <th>Day</th>
            {IMPACT_SERIES.map((s) => (
              <th key={s.key}>{s.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {[...days].reverse().map((d) => (
            <tr key={d.day}>
              <td>{d.day}</td>
              {IMPACT_SERIES.map((s) => (
                <td key={s.key} className="num">
                  {d[s.key].toLocaleString()}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ImpactSvg({ days, policy }: { days: PolicyImpactDay[]; policy: string }) {
  const [hoverIndex, setHoverIndex] = useState<number | null>(null);
  const [boxRef, width] = useBoxWidth<HTMLDivElement>();
  const innerWidth = Math.max(1, width - PAD.left - PAD.right);
  const innerHeight = HEIGHT - PAD.top - PAD.bottom;
  const max = Math.max(1, ...days.map(total));
  const slot = innerWidth / days.length;
  const barWidth = Math.max(1, slot - (slot > 4 ? 1.5 : 0));
  const yFor = (n: number) => PAD.top + innerHeight - (n / max) * innerHeight;

  function handleMove(e: MouseEvent<SVGSVGElement>) {
    const rect = e.currentTarget.getBoundingClientRect();
    const relX = ((e.clientX - rect.left) / rect.width) * width;
    const idx = Math.floor((relX - PAD.left) / slot);
    setHoverIndex(Math.max(0, Math.min(days.length - 1, idx)));
  }

  const hovered = hoverIndex !== null ? days[hoverIndex] : null;
  const labelStride = Math.max(1, Math.ceil(days.length / Math.max(2, Math.floor(innerWidth / 70))));
  const summary = `Messages p=${policy} would have hit per day, ${days[0].day} to ${days[days.length - 1].day}. Busiest day: ${max.toLocaleString()}.`;

  return (
    <>
      <div className="chip-row protect-legend">
        {IMPACT_SERIES.map((s) => (
          <span key={s.key} className="chip-row protect-legend-item">
            <span className="protect-swatch" style={{ background: s.color }} />
            {s.label}
            {hovered && <strong className="num">{hovered[s.key].toLocaleString()}</strong>}
          </span>
        ))}
        {hovered && <span className="muted num protect-legend-day">{hovered.day}</span>}
      </div>
      <div ref={boxRef} className="protect-plot">
        <svg
          role="img"
          aria-label={summary}
          width={width}
          height={HEIGHT}
          viewBox={`0 0 ${width} ${HEIGHT}`}
          style={{ display: "block" }}
          onMouseMove={handleMove}
          onMouseLeave={() => setHoverIndex(null)}
        >
          {[0, 0.5, 1].map((f) => (
            <g key={f}>
              <line x1={PAD.left} x2={width - PAD.right} y1={yFor(max * f)} y2={yFor(max * f)} stroke="var(--border)" strokeWidth={1} />
              <text x={PAD.left - 6} y={yFor(max * f)} textAnchor="end" dominantBaseline="middle" fontSize={11} fill="var(--ink-muted)">
                {Math.round(max * f).toLocaleString()}
              </text>
            </g>
          ))}
          {days.map((d, i) => {
            const x = PAD.left + i * slot + (slot - barWidth) / 2;
            let below = 0;
            return (
              <g key={d.day} opacity={hoverIndex === null || hoverIndex === i ? 1 : 0.45}>
                {IMPACT_SERIES.map((s) => {
                  const value = d[s.key];
                  if (!value) return null;
                  const y = yFor(below + value);
                  const height = yFor(below) - y;
                  below += value;
                  return <rect key={s.key} x={x} y={y} width={barWidth} height={height} fill={s.color} />;
                })}
                {i % labelStride === 0 && (
                  <text x={PAD.left + i * slot + slot / 2} y={HEIGHT - 7} textAnchor="middle" fontSize={11} fill="var(--ink-muted)">
                    {d.day.slice(5)}
                  </text>
                )}
              </g>
            );
          })}
        </svg>
      </div>
    </>
  );
}
