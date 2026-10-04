import { useState } from "react";
import { useParams } from "@tanstack/react-router";
import type { TrafficRange } from "@soc/shared";
import { countryName, DEVICE_LABELS, flag } from "../lib/format.ts";
import { useMode } from "../lib/prefs.ts";
import { useBreakdown } from "../lib/traffic.ts";
import { BarList } from "../ui/charts.tsx";
import { Panel } from "../ui/Panel.tsx";
import { RangePicker } from "../ui/RangePicker.tsx";

const mono = (s: string) => <span className="font-mono">{s}</span>;

export function SiteVisitorsPage() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId/visitors" });
  const [range, setRange] = useState<TrafficRange>("7d");
  const [mode] = useMode();
  const countries = useBreakdown(orgId, siteId, range, "country", "humans", 15);
  const pages = useBreakdown(orgId, siteId, range, "path", "humans", 15);
  const referrers = useBreakdown(orgId, siteId, range, "referrer", "humans", 10);
  const devices = useBreakdown(orgId, siteId, range, "device", "humans", 4);
  const asns = useBreakdown(orgId, siteId, range, "asn", "humans", 10);
  const total = (devices.data ?? []).reduce((n, r) => n + r.n, 0);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-ink-soft">People only. Bots are on the Bots tab.</p>
        <RangePicker value={range} onChange={setRange} />
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <Panel>
          <BarList
            title="Countries"
            empty="No visitors in this period."
            total={total || undefined}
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
        <Panel>
          <BarList
            title="Pages"
            empty="No page views in this period."
            rows={(pages.data ?? []).map((r) => ({
              key: r.key,
              text: r.key,
              label: mono(r.key),
              n: r.n,
            }))}
          />
        </Panel>
        <Panel>
          <BarList
            title="Where they came from"
            empty="Nobody arrived from another website in this period. Direct visits and bookmarks don't count here."
            rows={(referrers.data ?? []).map((r) => ({
              key: r.key,
              text: r.key,
              label: mono(r.key),
              n: r.n,
            }))}
          />
        </Panel>
        <Panel>
          <BarList
            title="Devices"
            empty="No visitors in this period."
            total={total || undefined}
            rows={(devices.data ?? []).map((r) => ({
              key: r.key,
              text: DEVICE_LABELS[r.key] ?? r.key,
              label: DEVICE_LABELS[r.key] ?? r.key,
              n: r.n,
            }))}
          />
        </Panel>
        {mode === "expert" ? (
          <Panel>
            <BarList
              title="Networks (ASN)"
              empty="No network data in this period."
              rows={(asns.data ?? []).map((r) => ({
                key: r.key,
                text: `AS${r.key}`,
                label: mono(`AS${r.key}`),
                n: r.n,
              }))}
            />
          </Panel>
        ) : null}
      </div>
    </div>
  );
}
