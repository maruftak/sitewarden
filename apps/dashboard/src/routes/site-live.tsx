import { useParams } from "@tanstack/react-router";
import type { LiveRow } from "@soc/shared";
import { botLabel, countryName, flag, formatTime } from "../lib/format.ts";
import { useMode } from "../lib/prefs.ts";
import { useSite } from "../lib/site.ts";
import { useLive } from "../lib/traffic.ts";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { EmptyState, Panel } from "../ui/Panel.tsx";

type Kind = "attack" | "bot" | "person";

function kindOf(r: LiveRow): Kind {
  if (r.rules) return "attack";
  return r.bot === "human" ? "person" : "bot";
}

/** Colour always comes with a word (SPEC §10). */
const BADGE: Record<Kind, { label: string; cls: string }> = {
  attack: { label: "Attack", cls: "bg-alert-wash text-ink ring-alert/40" },
  bot: { label: "Bot", cls: "bg-attention-wash text-ink ring-attention/40" },
  person: { label: "Person", cls: "bg-ok-wash text-ink ring-ok/40" },
};

function what(r: LiveRow): string {
  if (r.rules) return `Matched ${r.rules}`;
  if (r.bot === "human")
    return r.kind === "pageview" || r.kind === "page" ? "Viewed a page" : "Made a request";
  return r.botName || botLabel(r.bot);
}

export function SiteLivePage() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId/live" });
  const site = useSite(orgId, siteId);
  const live = useLive(orgId, siteId);
  const [mode] = useMode();
  const expert = mode === "expert";

  if (live.isPending) return <Loading />;
  if (live.isError) return <ApiErrorView error={live.error} />;
  const tz = site.data?.timezone;

  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-ink-soft" aria-live="polite">
        The latest 100 requests from the past day. Refreshes every 10 seconds while this tab is
        open.
      </p>
      {live.data.length === 0 ? (
        <EmptyState title="Nothing in the last day">
          Requests appear here a few seconds after they reach your site. Connect your website to
          start seeing them.
        </EmptyState>
      ) : (
        <Panel className="overflow-x-auto p-0 sm:p-0">
          <table className="w-full text-left text-sm">
            <caption className="sr-only">Latest requests, newest first</caption>
            <thead className="text-ink-soft">
              <tr className="border-b border-rule">
                <th scope="col" className="px-4 py-2 font-medium">
                  Time
                </th>
                <th scope="col" className="px-4 py-2 font-medium">
                  Who
                </th>
                <th scope="col" className="px-4 py-2 font-medium">
                  Page
                </th>
                <th scope="col" className="px-4 py-2 font-medium">
                  From
                </th>
                {expert ? (
                  <>
                    <th scope="col" className="px-4 py-2 font-medium">
                      Request
                    </th>
                    <th scope="col" className="px-4 py-2 font-medium">
                      ASN
                    </th>
                    <th scope="col" className="px-4 py-2 font-medium">
                      Source
                    </th>
                  </>
                ) : null}
              </tr>
            </thead>
            <tbody>
              {live.data.map((r, i) => {
                const k = kindOf(r);
                const t = formatTime(r.ts, tz);
                return (
                  <tr key={`${r.ts}-${i}`} className="border-b border-rule/60 last:border-0">
                    <td className="px-4 py-2 whitespace-nowrap text-ink-soft" title={t.utc}>
                      {t.text}
                    </td>
                    <td className="px-4 py-2">
                      <span
                        className={`mr-2 inline-block rounded-full px-2 py-0.5 text-xs font-medium ring-1 ${BADGE[k].cls}`}
                      >
                        {BADGE[k].label}
                      </span>
                      {what(r)}
                    </td>
                    <td className="max-w-[16rem] truncate px-4 py-2 font-mono" title={r.path}>
                      {r.path}
                    </td>
                    <td className="px-4 py-2 whitespace-nowrap">
                      <span aria-hidden className="mr-1">
                        {flag(r.country)}
                      </span>
                      {r.country ? countryName(r.country) : "Unknown"}
                    </td>
                    {expert ? (
                      <>
                        <td className="px-4 py-2 font-mono whitespace-nowrap">
                          {r.method} {r.status || ""}
                        </td>
                        <td className="px-4 py-2 font-mono">{r.asn ? `AS${r.asn}` : ""}</td>
                        <td className="px-4 py-2">{r.source}</td>
                      </>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </Panel>
      )}
    </div>
  );
}
