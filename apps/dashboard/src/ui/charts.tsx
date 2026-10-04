import { useId, useState, type KeyboardEvent, type ReactNode } from "react";
import { formatCount } from "../lib/format.ts";

/**
 * Charts are part of the design system (SPEC §10): one y-axis, 2px lines,
 * recessive grid, text in ink tokens, a legend for two series, hover and
 * keyboard read-outs, and a table view so nothing depends on seeing colour.
 * Series colours (--series-1/2) were validated for light and dark surfaces.
 */

export interface ChartSeries {
  id: string;
  label: string;
  color: "series-1" | "series-2";
  values: number[];
  /** Fill under the line (the primary series only). */
  area?: boolean;
}

/** Full class names so Tailwind's scanner sees them. */
const SERIES_CLASS = {
  "series-1": { bg: "bg-series-1", fill: "fill-series-1", stroke: "stroke-series-1" },
  "series-2": { bg: "bg-series-2", fill: "fill-series-2", stroke: "stroke-series-2" },
} as const;

const W = 600;
const H = 180;

function niceMax(n: number): number {
  if (n <= 4) return 4;
  const pow = 10 ** Math.floor(Math.log10(n));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * pow).find((s) => s * 4 >= n) ?? pow * 10;
  return step * 4;
}

function path(values: number[], max: number): string {
  const n = values.length;
  return values
    .map((v, i) => {
      const x = n === 1 ? W / 2 : (i / (n - 1)) * W;
      const y = H - (v / max) * H;
      return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
}

export function TimeSeriesChart({
  title,
  times,
  series,
  formatTime,
}: {
  title: string;
  times: number[];
  series: ChartSeries[];
  formatTime: (t: number) => string;
}) {
  const [active, setActive] = useState<number | null>(null);
  const tableId = useId();
  const n = times.length;
  const max = niceMax(Math.max(0, ...series.flatMap((s) => s.values)));
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => f * max);
  const at = (i: number) => (n === 1 ? 50 : (i / (n - 1)) * 100);
  const labelIdx = n <= 1 ? [0] : [0, Math.floor((n - 1) / 2), n - 1];

  function onMove(clientX: number, rect: DOMRect) {
    if (!n) return;
    const f = Math.min(1, Math.max(0, (clientX - rect.left) / rect.width));
    setActive(Math.round(f * (n - 1)));
  }

  function onKey(e: KeyboardEvent) {
    if (!n) return;
    const delta = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (e.key === "Escape") return setActive(null);
    if (!delta) return;
    e.preventDefault();
    setActive((i) => Math.min(n - 1, Math.max(0, (i ?? (delta > 0 ? -1 : n)) + delta)));
  }

  const total = (s: ChartSeries) => s.values.reduce((a, b) => a + b, 0);
  const summary = series.map((s) => `${s.label}: ${formatCount(total(s))}`).join(", ");

  return (
    <figure className="flex flex-col gap-3">
      <figcaption className="flex flex-wrap items-baseline justify-between gap-2">
        <span className="font-semibold">{title}</span>
        {series.length > 1 ? (
          <ul className="flex flex-wrap gap-4 text-sm text-ink-soft" aria-label="Legend">
            {series.map((s) => (
              <li key={s.id} className="flex items-center gap-1.5">
                <span
                  aria-hidden
                  className={`h-0.5 w-4 rounded-full ${SERIES_CLASS[s.color].bg}`}
                />
                {s.label}
              </li>
            ))}
          </ul>
        ) : null}
      </figcaption>

      <div className="flex gap-2">
        <div
          aria-hidden
          className="flex h-[180px] flex-col justify-between py-0 text-right font-mono text-[0.7rem] text-ink-soft tabular-nums"
        >
          {[...ticks].reverse().map((t) => (
            <span
              key={t}
              className="-translate-y-1/2 leading-none first:translate-y-0 last:translate-y-0"
            >
              {formatCount(t)}
            </span>
          ))}
        </div>
        <div className="relative min-w-0 flex-1">
          <div
            role="img"
            tabIndex={0}
            aria-label={`${title}. ${summary}. Use the left and right arrow keys to read each point.`}
            aria-describedby={tableId}
            onMouseMove={(e) => onMove(e.clientX, e.currentTarget.getBoundingClientRect())}
            onMouseLeave={() => setActive(null)}
            onKeyDown={onKey}
            onBlur={() => setActive(null)}
            className="relative h-[180px] rounded-md focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-focus"
          >
            <svg
              viewBox={`0 0 ${W} ${H}`}
              preserveAspectRatio="none"
              className="absolute inset-0 h-full w-full overflow-visible"
              aria-hidden
            >
              {ticks.map((t) => (
                <line
                  key={t}
                  x1={0}
                  x2={W}
                  y1={H - (t / max) * H}
                  y2={H - (t / max) * H}
                  className="stroke-rule"
                  strokeWidth={1}
                  vectorEffect="non-scaling-stroke"
                />
              ))}
              {series.map((s) =>
                s.area && n > 1 ? (
                  <path
                    key={`${s.id}-area`}
                    d={`${path(s.values, max)} L${W},${H} L0,${H} Z`}
                    className={SERIES_CLASS[s.color].fill}
                    fillOpacity={0.12}
                  />
                ) : null,
              )}
              {series.map((s) => (
                <path
                  key={s.id}
                  d={path(s.values, max)}
                  fill="none"
                  className={SERIES_CLASS[s.color].stroke}
                  strokeWidth={2}
                  strokeLinejoin="round"
                  strokeLinecap="round"
                  vectorEffect="non-scaling-stroke"
                />
              ))}
            </svg>
            {active !== null ? (
              <>
                <div
                  aria-hidden
                  className="pointer-events-none absolute inset-y-0 w-px bg-ink-faint"
                  style={{ left: `${at(active)}%` }}
                />
                {series.map((s) => (
                  <span
                    key={s.id}
                    aria-hidden
                    className={`pointer-events-none absolute size-2.5 -translate-x-1/2 translate-y-1/2 rounded-full ${SERIES_CLASS[s.color].bg} ring-2 ring-paper-raised`}
                    style={{
                      left: `${at(active)}%`,
                      bottom: `${((s.values[active] ?? 0) / max) * 100}%`,
                    }}
                  />
                ))}
                <div
                  role="status"
                  className="pointer-events-none absolute top-0 z-10 rounded-lg bg-paper-raised px-3 py-2 text-sm shadow-raised ring-1 ring-rule"
                  style={
                    at(active) > 60
                      ? { right: `${100 - at(active) + 2}%` }
                      : { left: `${at(active) + 2}%` }
                  }
                >
                  <p className="mb-1 font-medium">{formatTime(times[active] ?? 0)}</p>
                  {series.map((s) => (
                    <p key={s.id} className="flex items-center gap-2 text-ink-soft">
                      <span
                        aria-hidden
                        className={`size-2 rounded-full ${SERIES_CLASS[s.color].bg}`}
                      />
                      {s.label}
                      <span className="ml-auto pl-4 font-medium text-ink tabular-nums">
                        {formatCount(s.values[active] ?? 0)}
                      </span>
                    </p>
                  ))}
                </div>
              </>
            ) : null}
          </div>
          <div aria-hidden className="relative mt-2 h-4 font-mono text-[0.7rem] text-ink-soft">
            {labelIdx.map((i, k) => (
              <span
                key={i}
                className={`absolute whitespace-nowrap ${k === 0 ? "left-0" : k === labelIdx.length - 1 ? "right-0" : "-translate-x-1/2"}`}
                style={k > 0 && k < labelIdx.length - 1 ? { left: `${at(i)}%` } : undefined}
              >
                {formatTime(times[i] ?? 0)}
              </span>
            ))}
          </div>
        </div>
      </div>

      <details className="text-sm text-ink-soft">
        <summary className="cursor-pointer self-start hover:text-ink">Show as a table</summary>
        <table id={tableId} className="mt-2 w-full text-left tabular-nums">
          <thead>
            <tr className="border-b border-rule">
              <th scope="col" className="py-1 font-medium">
                Time
              </th>
              {series.map((s) => (
                <th key={s.id} scope="col" className="py-1 text-right font-medium">
                  {s.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {times.map((t, i) => (
              <tr key={t} className="border-b border-rule/60">
                <td className="py-1">{formatTime(t)}</td>
                {series.map((s) => (
                  <td key={s.id} className="py-1 text-right">
                    {formatCount(s.values[i] ?? 0)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </figure>
  );
}

export interface BarRow {
  key: string;
  label: ReactNode;
  /** Plain text for screen readers when label holds markup. */
  text?: string;
  n: number;
}

/** Ranked horizontal bars, one hue, every value labelled (no tooltip needed). */
export function BarList({
  title,
  rows,
  empty,
  total,
  footer,
}: {
  title: string;
  rows: BarRow[];
  empty: ReactNode;
  /** When given, values show as a share of it too. */
  total?: number;
  footer?: ReactNode;
}) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  return (
    <section className="flex flex-col gap-3" aria-label={title}>
      <h3 className="font-semibold">{title}</h3>
      {rows.length === 0 ? (
        <p className="text-sm text-ink-soft">{empty}</p>
      ) : (
        <ol className="flex flex-col gap-1.5">
          {rows.map((r) => (
            <li
              key={r.key}
              className="relative flex items-center gap-3 rounded-md px-2 py-1.5 text-sm"
            >
              <span
                aria-hidden
                className="absolute inset-y-0 left-0 rounded-r-[4px] bg-series-1/15"
                style={{ width: `${Math.max(1, (r.n / max) * 100)}%` }}
              />
              <span className="relative min-w-0 flex-1 truncate" title={r.text}>
                {r.label}
              </span>
              <span className="relative font-medium tabular-nums">
                {formatCount(r.n)}
                {total ? (
                  <span className="ml-2 font-normal text-ink-soft">
                    {Math.round((r.n / total) * 100)}%
                  </span>
                ) : null}
              </span>
            </li>
          ))}
        </ol>
      )}
      {footer}
    </section>
  );
}

/** A headline number. Tone follows meaning only (SPEC §10), never decoration. */
export function StatTile({
  label,
  value,
  hint,
  tone,
}: {
  label: ReactNode;
  value: string;
  hint?: ReactNode;
  tone?: "ok" | "attention" | "alert";
}) {
  const ring =
    tone === "alert" ? "ring-alert/50" : tone === "attention" ? "ring-attention/50" : "ring-rule";
  return (
    <div
      className={`flex flex-col gap-1 rounded-2xl bg-paper-raised p-4 shadow-raised ring-1 ${ring}`}
    >
      <span className="text-sm text-ink-soft">{label}</span>
      <span className="text-3xl font-semibold tracking-tight tabular-nums">{value}</span>
      {hint ? <span className="text-xs text-ink-soft">{hint}</span> : null}
    </div>
  );
}
