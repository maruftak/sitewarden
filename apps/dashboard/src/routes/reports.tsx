import { useState } from "react";
import { Link, useParams } from "@tanstack/react-router";
import { formatCount } from "../lib/format.ts";
import { daysAgo, reportCsvUrl, useReport, type ReportDay } from "../lib/operations.ts";
import { useMode } from "../lib/prefs.ts";
import { useSession } from "../lib/session.ts";
import { Button } from "../ui/Button.tsx";
import { Field } from "../ui/Field.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { EmptyState, PageTitle, Panel } from "../ui/Panel.tsx";
import { Segmented } from "../ui/Segmented.tsx";

type Preset = "7" | "30" | "90";

interface Totals {
  pageviews: number;
  visitors: number;
  botRequests: number;
  attackEvents: number;
}

function totals(days: ReportDay[]): Totals {
  return days.reduce(
    (t, d) => ({
      pageviews: t.pageviews + d.pageviews,
      visitors: t.visitors + d.visitors,
      botRequests: t.botRequests + d.botRequests,
      attackEvents: t.attackEvents + d.attackEvents,
    }),
    { pageviews: 0, visitors: 0, botRequests: 0, attackEvents: 0 },
  );
}

export function ReportsPage() {
  const { orgId } = useParams({ from: "/o/$orgId/reports" });
  const session = useSession();
  const [mode] = useMode();
  const [preset, setPreset] = useState<Preset>("30");
  const [custom, setCustom] = useState<{ from: string; to: string } | null>(null);
  const from = custom?.from ?? daysAgo(Number(preset) - 1);
  const to = custom?.to ?? daysAgo(0);
  const report = useReport(orgId, from, to);
  const orgName = session.data?.memberships.find((m) => m.orgId === orgId)?.orgName;

  return (
    <div className="animate-rise flex flex-col gap-8 print:gap-4">
      <Link
        to="/o/$orgId"
        params={{ orgId }}
        className="self-start text-sm text-ink-soft hover:text-ink print:hidden"
      >
        ← All websites
      </Link>
      <PageTitle eyebrow={orgName ?? "Workspace"} title="Reports">
        Visits, bots and attacks for every website, from {from} to {to}. Someone who comes back an
        hour or more later counts as another visit.
      </PageTitle>
      <div className="flex flex-wrap items-end gap-3 print:hidden">
        <Segmented<Preset>
          label="Period"
          value={custom ? ("" as Preset) : preset}
          onChange={(p) => {
            setCustom(null);
            setPreset(p);
          }}
          options={[
            { id: "7", label: "7 days" },
            { id: "30", label: "30 days" },
            { id: "90", label: "90 days" },
          ]}
        />
        {mode === "expert" ? (
          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              const data = new FormData(e.currentTarget);
              setCustom({ from: String(data.get("from")), to: String(data.get("to")) });
            }}
          >
            <Field label="From" name="from" type="date" defaultValue={from} className="w-44" />
            <Field label="To" name="to" type="date" defaultValue={to} className="w-44" />
            <Button type="submit" variant="secondary">
              Show
            </Button>
          </form>
        ) : null}
        <a
          href={reportCsvUrl(orgId, from, to)}
          download
          className="text-sm underline underline-offset-4"
        >
          Download CSV
        </a>
        <Button variant="quiet" onClick={() => window.print()}>
          Print
        </Button>
      </div>
      {report.isPending ? (
        <Loading />
      ) : report.isError ? (
        <ApiErrorView error={report.error} />
      ) : report.data.days.length === 0 ? (
        <EmptyState title="Nothing to report yet">
          Reports are built every hour from your sites' traffic. Connect a website and check back
          tomorrow.
        </EmptyState>
      ) : (
        <ReportBody
          days={report.data.days}
          incidents={report.data.incidents}
          sites={report.data.sites}
          expert={mode === "expert"}
        />
      )}
    </div>
  );
}

function ReportBody({
  days,
  incidents,
  sites,
  expert,
}: {
  days: ReportDay[];
  incidents: { siteId: string; severity: string; n: number }[];
  sites: { id: string; domain: string }[];
  expert: boolean;
}) {
  return (
    <div className="flex flex-col gap-4">
      {sites.map((s) => {
        const mine = days.filter((d) => d.siteId === s.id);
        if (!mine.length) return null;
        const t = totals(mine);
        const inc = incidents.filter((i) => i.siteId === s.id);
        const serious = inc
          .filter((i) => i.severity === "high" || i.severity === "critical")
          .reduce((n, i) => n + i.n, 0);
        return (
          <Panel key={s.id} className="flex flex-col gap-3 break-inside-avoid">
            <h2 className="text-lg font-semibold break-all">{s.domain}</h2>
            <dl className="grid grid-cols-2 gap-3 sm:grid-cols-5">
              {(
                [
                  ["Visits", t.visitors],
                  ["Page views", t.pageviews],
                  ["Bot requests", t.botRequests],
                  ["Attack attempts", t.attackEvents],
                  ["Incidents (high or critical)", serious],
                ] as const
              ).map(([label, value]) => (
                <div key={label} className="flex flex-col">
                  <dt className="text-sm text-ink-soft">{label}</dt>
                  <dd className="text-2xl font-semibold tabular-nums">{formatCount(value)}</dd>
                </div>
              ))}
            </dl>
            {expert ? (
              <table className="w-full text-left text-sm">
                <caption className="sr-only">Daily figures for {s.domain}</caption>
                <thead className="text-ink-soft">
                  <tr>
                    <th scope="col" className="py-1 font-medium">
                      Day
                    </th>
                    <th scope="col" className="py-1 text-right font-medium">
                      Visits
                    </th>
                    <th scope="col" className="py-1 text-right font-medium">
                      Page views
                    </th>
                    <th scope="col" className="py-1 text-right font-medium">
                      Bots
                    </th>
                    <th scope="col" className="py-1 text-right font-medium">
                      Attacks
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {mine.map((d) => (
                    <tr key={d.day} className="border-t border-rule/60">
                      <td className="py-1">{d.day}</td>
                      <td className="py-1 text-right tabular-nums">{formatCount(d.visitors)}</td>
                      <td className="py-1 text-right tabular-nums">{formatCount(d.pageviews)}</td>
                      <td className="py-1 text-right tabular-nums">{formatCount(d.botRequests)}</td>
                      <td className="py-1 text-right tabular-nums">
                        {formatCount(d.attackEvents)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : null}
          </Panel>
        );
      })}
    </div>
  );
}
