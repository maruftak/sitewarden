import { useState } from "react";
import { useParams } from "@tanstack/react-router";
import type { TrafficRange } from "@soc/shared";
import { formatCount, formatPercent } from "../lib/format.ts";
import { useLogins } from "../lib/security.ts";
import { useSite } from "../lib/site.ts";
import { StatTile, TimeSeriesChart } from "../ui/charts.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { IncidentList } from "../ui/IncidentList.tsx";
import { EmptyState, Panel } from "../ui/Panel.tsx";
import { RangePicker, rangeTimeFormatter } from "../ui/RangePicker.tsx";

export function SiteLoginsPage() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId/logins" });
  const [range, setRange] = useState<TrafficRange>("7d");
  const logins = useLogins(orgId, siteId, range);
  const site = useSite(orgId, siteId);
  if (logins.isPending) return <Loading />;
  if (logins.isError) return <ApiErrorView error={logins.error} />;
  const r = logins.data;
  const all = r.totals.success + r.totals.failure;
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-ink-soft">
          Sign-ins to your website, reported by the server SDK or plugin.
        </p>
        <RangePicker value={range} onChange={setRange} />
      </div>
      {all === 0 && r.totals.mfaFailure === 0 ? (
        <EmptyState title="No logins reported yet">
          Connect the Node.js SDK and call monitor.auth() after your own login check (or install the
          WordPress plugin, coming soon) to see who signs in and what fails.
        </EmptyState>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <StatTile label="Successful logins" value={formatCount(r.totals.success)} />
            <StatTile label="Failed logins" value={formatCount(r.totals.failure)} />
            <StatTile label="Failure rate" value={formatPercent(r.totals.failure, all)} />
            <StatTile label="Second-step failures" value={formatCount(r.totals.mfaFailure)} />
          </div>
          <Panel>
            <TimeSeriesChart
              title="Logins"
              times={r.series.map((p) => p.t)}
              formatTime={rangeTimeFormatter(range, site.data?.timezone)}
              series={[
                {
                  id: "success",
                  label: "Successful",
                  color: "series-1",
                  area: true,
                  values: r.series.map((p) => p.success),
                },
                {
                  id: "failure",
                  label: "Failed",
                  color: "series-2",
                  values: r.series.map((p) => p.failure),
                },
              ]}
            />
          </Panel>
        </>
      )}
      <section className="flex flex-col gap-3" aria-label="Risky logins">
        <h2 className="text-lg font-semibold">Risky logins</h2>
        <IncidentList
          orgId={orgId}
          incidents={r.risky}
          empty={{
            title: "None",
            body: "Logins after many failures, from new countries, from impossible places or from anonymous networks appear here.",
          }}
        />
      </section>
    </div>
  );
}
