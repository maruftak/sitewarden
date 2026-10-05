import { useState } from "react";
import { useParams } from "@tanstack/react-router";
import type { TrafficRange } from "@soc/shared";
import { formatTime, timeAgo } from "../lib/format.ts";
import { daysUntil, useUptime, type UptimeStatus } from "../lib/operations.ts";
import { useMode } from "../lib/prefs.ts";
import { useSite } from "../lib/site.ts";
import { Banner } from "../ui/Banner.tsx";
import { StatTile, TimeSeriesChart } from "../ui/charts.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { EmptyState, Panel } from "../ui/Panel.tsx";
import { RangePicker, rangeTimeFormatter } from "../ui/RangePicker.tsx";

const STATUS: Record<UptimeStatus, { label: string; tone: "ok" | "attention" | "alert" }> = {
  up: { label: "Up", tone: "ok" },
  degraded: { label: "Slow", tone: "attention" },
  down: { label: "Down", tone: "alert" },
};

function certificateTile(expires: number | null) {
  if (expires === null)
    return { value: "Checking", hint: "We look at it once a day.", tone: undefined };
  const days = daysUntil(expires);
  if (days < 0)
    return {
      value: "Expired",
      hint: "Visitors see a warning. Renew it now.",
      tone: "alert" as const,
    };
  return {
    value: `${days} day${days === 1 ? "" : "s"}`,
    hint: `Until ${new Date(expires).toISOString().slice(0, 10)}`,
    tone: days <= 14 ? ("attention" as const) : undefined,
  };
}

export function SiteUptimePage() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId/uptime" });
  const [range, setRange] = useState<TrafficRange>("24h");
  const uptime = useUptime(orgId, siteId, range);
  const site = useSite(orgId, siteId);
  const [mode] = useMode();
  if (uptime.isPending) return <Loading />;
  if (uptime.isError) return <ApiErrorView error={uptime.error} />;
  const { state, availability, changes, series } = uptime.data;
  const tz = site.data?.timezone;

  if (!state) {
    return (
      <EmptyState title="The first check is on its way">
        We load your home page every few minutes, like a visitor would, and tell your alert channels
        if it stops answering. Results appear here within five minutes of confirming you own the
        site.
      </EmptyState>
    );
  }

  const s = STATUS[state.status];
  const cert = certificateTile(state.tlsExpiresAt);
  const shown = mode === "expert" ? changes : changes.slice(0, 5);
  return (
    <div className="flex flex-col gap-6">
      <Banner
        tone={s.tone}
        title={
          state.status === "up"
            ? "Your site is up"
            : state.status === "degraded"
              ? "Your site is slow to answer"
              : "Your site isn't answering"
        }
      >
        Since {formatTime(state.since, tz).text} ({timeAgo(state.since)}).
      </Banner>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-semibold">Uptime and speed</h2>
        <RangePicker value={range} onChange={setRange} />
      </div>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Now" value={s.label} tone={s.tone === "ok" ? undefined : s.tone} />
        <StatTile
          label="Available"
          value={availability === null ? "–" : `${availability}%`}
          hint="Time not down in this range"
          tone={availability !== null && availability < 99 ? "attention" : undefined}
        />
        <StatTile
          label="Response time"
          value={state.lastLatencyMs === null ? "–" : `${state.lastLatencyMs} ms`}
          hint="At the last change"
        />
        <StatTile label="HTTPS certificate" value={cert.value} hint={cert.hint} tone={cert.tone} />
      </div>
      {series && series.length ? (
        <Panel>
          <TimeSeriesChart
            title="Response time (ms)"
            times={series.map((p) => p.t)}
            formatTime={rangeTimeFormatter(range, tz)}
            series={[
              {
                id: "ms",
                label: "Average response time",
                color: "series-1",
                area: true,
                values: series.map((p) => p.ms ?? 0),
              },
            ]}
          />
        </Panel>
      ) : series === null ? (
        <p className="text-sm text-ink-soft">
          Response-time history is kept by the hosted service; this copy only stores changes.
        </p>
      ) : null}
      <Panel className="flex flex-col gap-3">
        <h3 className="text-lg font-semibold">Changes</h3>
        {shown.length === 0 ? (
          <p className="text-sm text-ink-soft">No changes in this range. Steady is good.</p>
        ) : (
          <ol className="flex flex-col divide-y divide-rule">
            {shown.map((c) => {
              const t = formatTime(c.ts, tz);
              return (
                <li
                  key={`${c.ts}-${c.status}`}
                  className="flex flex-wrap items-baseline gap-x-4 gap-y-1 py-2 text-sm"
                >
                  <time
                    dateTime={new Date(c.ts).toISOString()}
                    title={t.utc}
                    className="w-44 shrink-0 text-ink-soft"
                  >
                    {t.text}
                  </time>
                  <span className="font-medium">{STATUS[c.status].label}</span>
                  {c.reason ? <span className="text-ink-soft">{c.reason}</span> : null}
                  {mode === "expert" && c.latencyMs !== null ? (
                    <span className="font-mono text-xs text-ink-soft">{c.latencyMs} ms</span>
                  ) : null}
                </li>
              );
            })}
          </ol>
        )}
      </Panel>
    </div>
  );
}
