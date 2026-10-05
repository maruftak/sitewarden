import { useState } from "react";
import { Link, useParams } from "@tanstack/react-router";
import { RULES_BRIEF } from "../lib/rules-brief.ts";
import { countryName, flag, formatTime } from "../lib/format.ts";
import { useMode } from "../lib/prefs.ts";
import { isIp, STATUS_LABEL, useIncident, useSecurityActions } from "../lib/security.ts";
import { useCanManage, useSite } from "../lib/site.ts";
import { useSession } from "../lib/session.ts";
import { Banner } from "../ui/Banner.tsx";
import { AiNote, IncidentResponse } from "../ui/IncidentResponse.tsx";
import { Button } from "../ui/Button.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { Panel } from "../ui/Panel.tsx";
import { SeverityBadge } from "../ui/SeverityBadge.tsx";
import { Term } from "../ui/Term.tsx";

const STAGE: Record<string, string> = {
  recon: "Looking around",
  attempt: "Trying to get in",
  access: "Possibly got in",
};

export function IncidentDetailPage() {
  const { orgId, siteId, incidentId } = useParams({
    from: "/o/$orgId/sites/$siteId/incidents/$incidentId",
  });
  const detail = useIncident(orgId, siteId, incidentId);
  const site = useSite(orgId, siteId);
  const session = useSession();
  const [mode] = useMode();
  const canManage = useCanManage(orgId);
  const role = session.data?.memberships.find((m) => m.orgId === orgId)?.role;
  const canAct = role !== "viewer";
  const actions = useSecurityActions(orgId, siteId);
  const [allowlist, setAllowlist] = useState(true);
  const [done, setDone] = useState<Set<number>>(new Set());

  if (detail.isPending) return <Loading />;
  if (detail.isError) return <ApiErrorView error={detail.error} />;
  const { incident: i, events, reputation } = detail.data;
  const tz = site.data?.timezone;
  const last = formatTime(i.lastSeen, tz);
  const first = formatTime(i.firstSeen, tz);
  const busy = actions.setStatus.isPending || actions.falsePositive.isPending;

  return (
    <div className="flex flex-col gap-6">
      <Link
        to="/o/$orgId/sites/$siteId/incidents"
        params={{ orgId, siteId }}
        className="self-start text-sm text-ink-soft hover:text-ink"
      >
        ← Incidents
      </Link>
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={i.severity} score={i.riskScore} />
          <span className="text-sm text-ink-soft">{STATUS_LABEL[i.status]}</span>
        </div>
        <h2 className="text-2xl font-semibold tracking-tight break-words">{i.title}</h2>
        <p className="text-sm text-ink-soft">
          <time dateTime={new Date(i.firstSeen).toISOString()} title={first.utc}>
            {first.text}
          </time>{" "}
          to{" "}
          <time dateTime={new Date(i.lastSeen).toISOString()} title={last.utc}>
            {last.text}
          </time>
        </p>
      </div>

      {i.possibleSuccess ? (
        <Banner tone="alert" title="This may have worked">
          Treat it as a break-in until you've checked. Start with the first step below.
        </Banner>
      ) : (
        <Banner tone="ok" title="No sign it worked">
          These were attempts. Following the steps below makes the next ones fail too.
        </Banner>
      )}

      <div className="grid gap-4 lg:grid-cols-[3fr_2fr]">
        <Panel className="flex flex-col gap-3">
          <h3 className="text-lg font-semibold">What happened</h3>
          <p className="max-w-prose">{i.summarySimple}</p>
          {reputation && reputation.otherSites > 0 ? (
            <p className="text-sm text-ink-soft">
              This address attacked {reputation.otherSites} other{" "}
              {reputation.otherSites === 1 ? "website" : "websites"} we watch this week.
            </p>
          ) : null}
          {mode === "expert" ? (
            <p className="font-mono text-sm break-words text-ink-soft">{i.summaryExpert}</p>
          ) : null}
        </Panel>
        <Panel className="flex flex-col gap-3">
          <h3 className="text-lg font-semibold">What to do</h3>
          <ul className="flex flex-col gap-2">
            {i.actions.map((a, n) => (
              <li key={a}>
                <label className="flex items-start gap-2 text-sm">
                  <input
                    type="checkbox"
                    className="mt-0.5 size-4 accent-ink"
                    checked={done.has(n)}
                    onChange={() =>
                      setDone((prev) => {
                        const next = new Set(prev);
                        if (next.has(n)) next.delete(n);
                        else next.add(n);
                        return next;
                      })
                    }
                  />
                  <span className={done.has(n) ? "text-ink-soft line-through" : ""}>{a}</span>
                </label>
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      {i.aiSummary ? <AiNote text={i.aiSummary} /> : null}

      <IncidentResponse orgId={orgId} siteId={siteId} incident={i} canManage={canManage} />

      {canAct ? (
        <Panel className="flex flex-col gap-4">
          <h3 className="text-lg font-semibold">Update this incident</h3>
          <div className="flex flex-wrap gap-2">
            {i.status !== "acknowledged" ? (
              <Button
                variant="secondary"
                busy={busy}
                onClick={() =>
                  actions.setStatus.mutate({ incidentId: i.id, status: "acknowledged" })
                }
              >
                I'm looking into it
              </Button>
            ) : null}
            {i.status !== "resolved" ? (
              <Button
                busy={busy}
                onClick={() => actions.setStatus.mutate({ incidentId: i.id, status: "resolved" })}
              >
                Mark resolved
              </Button>
            ) : (
              <Button
                variant="secondary"
                busy={busy}
                onClick={() => actions.setStatus.mutate({ incidentId: i.id, status: "open" })}
              >
                Reopen
              </Button>
            )}
          </div>
          {i.status !== "false_positive" ? (
            <div className="flex flex-col gap-2 border-t border-rule pt-4">
              <p className="text-sm text-ink-soft">
                Was this you, or a tool you use? Telling us improves future alerts.
              </p>
              {canManage && isIp(i.attackerKey) ? (
                <label className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    className="size-4 accent-ink"
                    checked={allowlist}
                    onChange={(e) => setAllowlist(e.target.checked)}
                  />
                  Never alert about <span className="font-mono">{i.attackerKey}</span> again
                </label>
              ) : null}
              <Button
                variant="quiet"
                className="self-start"
                busy={busy}
                onClick={() =>
                  actions.falsePositive.mutate({
                    incidentId: i.id,
                    allowlist: canManage && allowlist && isIp(i.attackerKey),
                  })
                }
              >
                This is me / not an attack
              </Button>
            </div>
          ) : null}
          {actions.setStatus.error || actions.falsePositive.error ? (
            <Banner tone="alert" title="That didn't save. Please try again." />
          ) : null}
        </Panel>
      ) : null}

      <Panel className="flex flex-col gap-3">
        <h3 className="text-lg font-semibold">Techniques, in order</h3>
        <ol className="flex flex-col gap-2">
          {i.techniques.map((t) => {
            const r = RULES_BRIEF[t];
            return (
              <li key={t} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-sm">
                <span className="w-32 shrink-0 text-ink-soft">{r ? STAGE[r.stage] : ""}</span>
                <span className="font-medium">{r?.name ?? t}</span>
                {mode === "expert" ? (
                  <span className="font-mono text-xs text-ink-soft">
                    {t}
                    {r?.mitre.length ? ` · ${r.mitre.join(", ")}` : ""}
                  </span>
                ) : null}
              </li>
            );
          })}
        </ol>
        {isIp(i.attackerKey) ? (
          <Link
            to="/o/$orgId/attackers/$ip"
            params={{ orgId, ip: i.attackerKey }}
            className="self-start text-sm underline underline-offset-4"
          >
            Everything <span className="font-mono">{i.attackerKey}</span> did across your sites
          </Link>
        ) : null}
      </Panel>

      {mode === "expert" ? (
        <Panel className="overflow-x-auto p-0 sm:p-0">
          <table className="w-full text-left text-sm">
            <caption className="px-4 pt-4 text-left text-lg font-semibold">
              Raw events{" "}
              <span className="text-sm font-normal text-ink-soft">
                (attacker-controlled text, shown as text)
              </span>
            </caption>
            <thead className="text-ink-soft">
              <tr className="border-b border-rule">
                <th scope="col" className="px-4 py-2 font-medium">
                  Time
                </th>
                <th scope="col" className="px-4 py-2 font-medium">
                  Event
                </th>
                <th scope="col" className="px-4 py-2 font-medium">
                  Request
                </th>
                <th scope="col" className="px-4 py-2 font-medium">
                  From
                </th>
                <th scope="col" className="px-4 py-2 font-medium">
                  Rules
                </th>
              </tr>
            </thead>
            <tbody>
              {events.map((e) => {
                const t = formatTime(e.ts, tz);
                return (
                  <tr key={e.id} className="border-b border-rule/60 align-top last:border-0">
                    <td className="px-4 py-2 whitespace-nowrap text-ink-soft" title={t.utc}>
                      {t.text}
                    </td>
                    <td className="px-4 py-2">{e.type}</td>
                    <td className="max-w-[28rem] px-4 py-2 font-mono text-xs break-all">
                      {e.method} {e.path}
                      {e.query ? `?${e.query}` : ""}
                      {e.status ? ` → ${e.status}` : ""}
                      {e.userAgent ? (
                        <span className="block text-ink-soft">{e.userAgent}</span>
                      ) : null}
                    </td>
                    <td className="px-4 py-2 whitespace-nowrap">
                      <span aria-hidden className="mr-1">
                        {flag(e.country ?? "")}
                      </span>
                      <span className="font-mono">{e.ip}</span>
                      {e.country ? (
                        <span className="block text-xs text-ink-soft">
                          {countryName(e.country)}
                        </span>
                      ) : null}
                    </td>
                    <td className="px-4 py-2 font-mono text-xs">{e.ruleIds.join(", ")}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </Panel>
      ) : (
        <p className="text-sm text-ink-soft">
          Switch to{" "}
          <Term explain="Expert mode shows raw events, payloads and MITRE ATT&CK mappings.">
            Expert
          </Term>{" "}
          for the raw events.
        </p>
      )}
    </div>
  );
}
