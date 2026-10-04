import { useState } from "react";
import { Link, useParams } from "@tanstack/react-router";
import type { TrafficRange } from "@soc/shared";
import { countryName, flag, formatCount, formatPercent, timeAgo } from "../lib/format.ts";
import { useMode } from "../lib/prefs.ts";
import { useCanManage, useSite } from "../lib/site.ts";
import { useSiteIncidents } from "../lib/security.ts";
import { fillSeries, useBreakdown, useOverview, useTrafficStatus } from "../lib/traffic.ts";
import { Banner } from "../ui/Banner.tsx";
import { BarList, StatTile, TimeSeriesChart } from "../ui/charts.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { Panel } from "../ui/Panel.tsx";
import { RangePicker, rangeTimeFormatter } from "../ui/RangePicker.tsx";
import { Term } from "../ui/Term.tsx";
import { VerifyPanel } from "./verify-panel.tsx";

function WaitingForFirstEvent({ orgId, siteId }: { orgId: string; siteId: string }) {
  return (
    <div className="flex flex-col gap-4">
      <Banner tone="ok" title="Ownership confirmed">
        Next, connect your website so we can see its visitors.
      </Banner>
      <Panel className="flex flex-col items-start gap-4">
        <div className="flex items-center gap-3" role="status" aria-live="polite">
          <span aria-hidden className="relative flex size-3">
            <span className="absolute inline-flex size-full animate-ping rounded-full bg-series-1 opacity-60 motion-reduce:animate-none" />
            <span className="relative inline-flex size-3 rounded-full bg-series-1" />
          </span>
          <h2 className="text-lg font-semibold">Waiting for the first visit</h2>
        </div>
        <p className="max-w-prose text-ink-soft">
          As soon as your website sends anything, this page fills in by itself. It usually takes
          under a minute after you add the code.
        </p>
        <Link
          to="/o/$orgId/sites/$siteId/connect"
          params={{ orgId, siteId }}
          className="inline-flex min-h-11 items-center rounded-lg bg-ink px-4 font-medium text-paper shadow-raised hover:bg-ink/90"
        >
          Connect your website
        </Link>
      </Panel>
    </div>
  );
}

/** "Is my website OK right now?" answered first (SPEC §10). */
function Health({ orgId, siteId, sampling }: { orgId: string; siteId: string; sampling: boolean }) {
  const incidents = useSiteIncidents(orgId, siteId);
  if (!incidents.data) return null;
  const open = incidents.data;
  const worst = open.some((i) => i.severity === "critical" || i.possibleSuccess)
    ? "alert"
    : "attention";
  return (
    <div className="flex flex-col gap-3">
      {open.length === 0 ? (
        <Banner tone="ok" title="All good">
          No open incidents on this website.
        </Banner>
      ) : (
        <Banner
          tone={worst}
          title={`${open.length} ${open.length === 1 ? "thing needs" : "things need"} attention`}
        >
          <Link
            to="/o/$orgId/sites/$siteId/incidents"
            params={{ orgId, siteId }}
            className="underline underline-offset-4"
          >
            {open[0]?.title}
          </Link>
          {open.length > 1 ? ` and ${open.length - 1} more` : ""}
        </Banner>
      )}
      {sampling ? (
        <Banner tone="info" title="Sampling active today">
          This site reached today's limit of stored security events. We keep counting everything and
          store a sample; incidents are unaffected.
        </Banner>
      ) : null}
    </div>
  );
}

function Stats({ orgId, siteId, timeZone }: { orgId: string; siteId: string; timeZone: string }) {
  const [range, setRange] = useState<TrafficRange>("24h");
  const [mode] = useMode();
  const overview = useOverview(orgId, siteId, range);
  const pages = useBreakdown(orgId, siteId, range, "path", "humans", 5);
  const countries = useBreakdown(orgId, siteId, range, "country", "humans", 5);
  const statuses = useBreakdown(orgId, siteId, range, "statusClass", "all", 6);

  if (overview.isPending) return <Loading />;
  if (overview.isError) return <ApiErrorView error={overview.error} />;
  const o = overview.data;
  const s = o.summary;
  const series = fillSeries(o.series, o.from, o.to, o.bucketMs);
  const hasViews = s.pageviews > 0;
  const traffic = hasViews ? s.pageviews : s.requests;
  const all = s.pageviews + s.requests;
  const fmt = rangeTimeFormatter(range, timeZone);

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-ink-soft">
          Last activity {o.lastEventAt ? timeAgo(o.lastEventAt) : "none yet"}.
        </p>
        <RangePicker value={range} onChange={setRange} />
      </div>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile
          label={
            <Term explain="Different people, counted once per day without cookies. Approximate.">
              Visitors
            </Term>
          }
          value={formatCount(s.visitors)}
        />
        <StatTile label={hasViews ? "Page views" : "Requests"} value={formatCount(traffic)} />
        <StatTile
          label="Automated traffic"
          value={formatPercent(s.botRequests, all)}
          hint={`${formatCount(s.botRequests)} bot ${s.botRequests === 1 ? "visit" : "visits"}`}
        />
        <StatTile
          label="Attack attempts"
          value={formatCount(s.attacks)}
          tone={s.attacks > 0 ? "attention" : undefined}
          hint={s.attacks > 0 ? "Details on the Incidents tab" : "None seen"}
        />
      </div>
      <Panel>
        <TimeSeriesChart
          title="Traffic"
          times={series.map((p) => p.t)}
          formatTime={fmt}
          series={[
            {
              id: "people",
              label: hasViews ? "Page views" : "Requests",
              color: "series-1",
              area: true,
              values: series.map((p) => (hasViews ? p.pageviews : p.requests)),
            },
            { id: "bots", label: "Bots", color: "series-2", values: series.map((p) => p.bots) },
          ]}
        />
      </Panel>
      <div className="grid gap-4 md:grid-cols-2">
        <Panel>
          <BarList
            title="Top pages"
            empty="No page views from people yet."
            rows={(pages.data ?? []).map((r) => ({
              key: r.key,
              label: <span className="font-mono">{r.key}</span>,
              text: r.key,
              n: r.n,
            }))}
            footer={
              <Link
                to="/o/$orgId/sites/$siteId/visitors"
                params={{ orgId, siteId }}
                className="self-start text-sm text-ink-soft underline underline-offset-4 hover:text-ink"
              >
                All visitor details
              </Link>
            }
          />
        </Panel>
        <Panel>
          <BarList
            title="Where visitors are"
            empty="No locations yet."
            rows={(countries.data ?? []).map((r) => ({
              key: r.key,
              text: countryName(r.key),
              label: (
                <>
                  <span aria-hidden className="mr-2">
                    {flag(r.key)}
                  </span>
                  {countryName(r.key)}
                </>
              ),
              n: r.n,
            }))}
          />
        </Panel>
      </div>
      {mode === "expert" ? (
        <Panel>
          <BarList
            title="Server responses by status"
            empty="Only server connections (edge connector, SDK) report status codes."
            rows={(statuses.data ?? []).map((r) => ({
              key: r.key,
              label: <span className="font-mono">{r.key}</span>,
              text: r.key,
              n: r.n,
            }))}
          />
        </Panel>
      ) : null}
    </div>
  );
}

export function SiteOverviewPage() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId/" });
  const site = useSite(orgId, siteId);
  const canManage = useCanManage(orgId);
  const verified = Boolean(site.data?.verifiedAt);
  const status = useTrafficStatus(orgId, siteId, verified);

  if (site.isPending) return <Loading />;
  if (site.isError) return <ApiErrorView error={site.error} />;
  if (!verified) {
    return (
      <div className="flex flex-col gap-4">
        <Banner tone="attention" title="Ownership not confirmed yet">
          We won't check this website until you prove it's yours.
        </Banner>
        {canManage ? (
          <Panel>
            <h2 className="mb-4 text-lg font-semibold">Confirm ownership</h2>
            <VerifyPanel orgId={orgId} site={site.data} onVerified={() => site.refetch()} />
          </Panel>
        ) : (
          <p className="text-ink-soft">Ask an owner or admin of this workspace to confirm it.</p>
        )}
      </div>
    );
  }
  if (status.isPending) return <Loading />;
  if (status.isError) return <ApiErrorView error={status.error} />;
  if (!status.data.lastEventAt) return <WaitingForFirstEvent orgId={orgId} siteId={siteId} />;
  return (
    <div className="flex flex-col gap-6">
      <Health orgId={orgId} siteId={siteId} sampling={Boolean(site.data.sampling)} />
      <Stats orgId={orgId} siteId={siteId} timeZone={site.data.timezone} />
    </div>
  );
}
