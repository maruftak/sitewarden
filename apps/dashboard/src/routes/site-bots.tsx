import { useMemo, useState } from "react";
import { useParams } from "@tanstack/react-router";
import { AI_CRAWLER_AGENTS } from "@soc/detections";
import type { TrafficRange } from "@soc/shared";
import { botLabel, formatPercent } from "../lib/format.ts";
import { useBreakdown } from "../lib/traffic.ts";
import { BarList, StatTile } from "../ui/charts.tsx";
import { CopyField } from "../ui/CopyField.tsx";
import { Panel } from "../ui/Panel.tsx";
import { RangePicker } from "../ui/RangePicker.tsx";
import { Term } from "../ui/Term.tsx";

/** robots.txt rules for the chosen AI crawlers (they're asked, not forced). */
export function robotsTxt(blocked: readonly string[]): string {
  if (blocked.length === 0) return "User-agent: *\nAllow: /\n";
  return `${blocked.map((a) => `User-agent: ${a}\nDisallow: /\n`).join("\n")}\nUser-agent: *\nAllow: /\n`;
}

function RobotsGenerator() {
  const [blocked, setBlocked] = useState<Set<string>>(new Set(AI_CRAWLER_AGENTS));
  const text = useMemo(() => robotsTxt([...blocked]), [blocked]);
  function toggle(agent: string) {
    setBlocked((prev) => {
      const next = new Set(prev);
      if (next.has(agent)) next.delete(agent);
      else next.add(agent);
      return next;
    });
  }
  return (
    <section className="flex flex-col gap-4" aria-labelledby="robots-heading">
      <h3 id="robots-heading" className="font-semibold">
        Allow or block AI crawlers
      </h3>
      <p className="max-w-prose text-sm text-ink-soft">
        Tick the crawlers you don't want, then put the result in a file called robots.txt at the top
        of your website. Well-behaved crawlers follow it; it can't stop the ones that ignore it.
      </p>
      <fieldset className="grid grid-cols-2 gap-x-4 gap-y-1 sm:grid-cols-3">
        <legend className="sr-only">AI crawlers to block</legend>
        {AI_CRAWLER_AGENTS.map((a) => (
          <label key={a} className="flex min-h-9 items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={blocked.has(a)}
              onChange={() => toggle(a)}
              className="size-4 accent-ink"
            />
            <span className="font-mono">{a}</span>
          </label>
        ))}
      </fieldset>
      <CopyField label="robots.txt" value={text} />
    </section>
  );
}

export function SiteBotsPage() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId/bots" });
  const [range, setRange] = useState<TrafficRange>("7d");
  const classes = useBreakdown(orgId, siteId, range, "bot", "all", 10);
  const names = useBreakdown(orgId, siteId, range, "botName", "bots", 15);
  const rows = classes.data ?? [];
  const all = rows.reduce((n, r) => n + r.n, 0);
  const bots = rows.filter((r) => r.key !== "human").reduce((n, r) => n + r.n, 0);
  const ai = rows.find((r) => r.key === "ai_crawler")?.n ?? 0;
  const fake = rows.find((r) => r.key === "fake_bot")?.n ?? 0;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-ink-soft">Everything that isn't a person browsing.</p>
        <RangePicker value={range} onChange={setRange} />
      </div>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-3">
        <StatTile label="Automated share of traffic" value={formatPercent(bots, all)} />
        <StatTile
          label={
            <Term explain="Programs that read websites to train or feed AI products, such as GPTBot or ClaudeBot.">
              AI crawlers
            </Term>
          }
          value={formatPercent(ai, all)}
        />
        <StatTile
          label={
            <Term explain="Something calling itself Google or Bing whose network address doesn't belong to that search engine.">
              Fake search engines
            </Term>
          }
          value={String(fake)}
          tone={fake > 0 ? "attention" : undefined}
        />
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <Panel>
          <BarList
            title="Kinds of traffic"
            empty="No traffic in this period."
            total={all || undefined}
            rows={rows.map((r) => ({
              key: r.key,
              text: botLabel(r.key),
              label: botLabel(r.key),
              n: r.n,
            }))}
          />
        </Panel>
        <Panel>
          <BarList
            title="Top bots"
            empty="No named bots in this period."
            rows={(names.data ?? []).map((r) => ({
              key: r.key,
              text: r.key,
              label: <span className="font-mono">{r.key}</span>,
              n: r.n,
            }))}
          />
        </Panel>
      </div>
      <Panel>
        <RobotsGenerator />
      </Panel>
    </div>
  );
}
