import { Link, useParams } from "@tanstack/react-router";
import { RULES_BRIEF } from "../lib/rules-brief.ts";
import { countryName, flag, formatTime } from "../lib/format.ts";
import { useAttacker } from "../lib/security.ts";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { IncidentList } from "../ui/IncidentList.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";
import { StatTile } from "../ui/charts.tsx";

/** One address across this workspace's sites (SPEC §10 "Attacker profile"). */
export function AttackerPage() {
  const { orgId, ip } = useParams({ from: "/o/$orgId/attackers/$ip" });
  const profile = useAttacker(orgId, ip);
  if (profile.isPending) return <Loading />;
  if (profile.isError) return <ApiErrorView error={profile.error} />;
  const p = profile.data;
  return (
    <div className="animate-rise flex flex-col gap-6">
      <Link
        to="/o/$orgId/incidents"
        params={{ orgId }}
        className="self-start text-sm text-ink-soft hover:text-ink"
      >
        ← Incidents
      </Link>
      <PageTitle eyebrow="Attacker" title={p.ip}>
        {p.country ? (
          <>
            <span aria-hidden className="mr-1">
              {flag(p.country)}
            </span>
            {countryName(p.country)}
          </>
        ) : (
          "Location unknown"
        )}
        {p.asn ? <span className="font-mono"> · AS{p.asn}</span> : null}
      </PageTitle>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Your sites it touched" value={String(p.sites.length)} />
        <StatTile label="Events (14 days)" value={String(p.events.length)} />
        <StatTile label="Incidents" value={String(p.incidents.length)} />
        <StatTile
          label="Other websites attacked"
          value={String(p.reputation?.otherSites ?? 0)}
          tone={(p.reputation?.score ?? 0) >= 70 ? "alert" : undefined}
          hint={p.reputation ? `Reputation ${p.reputation.score} / 100` : "No history elsewhere"}
        />
      </div>
      <Panel className="flex flex-col gap-3">
        <h2 className="text-lg font-semibold">What it tried</h2>
        {p.techniques.length ? (
          <ul className="flex flex-wrap gap-2">
            {p.techniques.map((t) => (
              <li key={t} className="rounded-full bg-paper-sunk px-3 py-1 text-sm">
                {RULES_BRIEF[t]?.name ?? t}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-ink-soft">Nothing that matched a rule in the last 14 days.</p>
        )}
      </Panel>
      <section className="flex flex-col gap-3" aria-label="Incidents from this address">
        <h2 className="text-lg font-semibold">Incidents</h2>
        <IncidentList
          orgId={orgId}
          incidents={p.incidents}
          showSite
          empty={{ title: "No incidents", body: "This address hasn't triggered an incident." }}
        />
      </section>
      {p.events.length ? (
        <Panel className="overflow-x-auto p-0 sm:p-0">
          <table className="w-full text-left text-sm">
            <caption className="px-4 pt-4 text-left text-lg font-semibold">Recent events</caption>
            <thead className="text-ink-soft">
              <tr className="border-b border-rule">
                <th scope="col" className="px-4 py-2 font-medium">
                  Time
                </th>
                <th scope="col" className="px-4 py-2 font-medium">
                  Site
                </th>
                <th scope="col" className="px-4 py-2 font-medium">
                  Request
                </th>
                <th scope="col" className="px-4 py-2 font-medium">
                  Rules
                </th>
              </tr>
            </thead>
            <tbody>
              {p.events.map((e) => {
                const t = formatTime(e.ts);
                return (
                  <tr key={e.id} className="border-b border-rule/60 align-top last:border-0">
                    <td className="px-4 py-2 whitespace-nowrap text-ink-soft" title={t.utc}>
                      {t.text}
                    </td>
                    <td className="px-4 py-2">{e.domain}</td>
                    <td className="max-w-[28rem] px-4 py-2 font-mono text-xs break-all">
                      {e.method} {e.path}
                      {e.query ? `?${e.query}` : ""}
                      {e.status ? ` → ${e.status}` : ""}
                    </td>
                    <td className="px-4 py-2 font-mono text-xs">{e.ruleIds.join(", ")}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </Panel>
      ) : null}
    </div>
  );
}
