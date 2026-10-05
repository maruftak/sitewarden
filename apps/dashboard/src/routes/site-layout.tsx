import { Link, Outlet, useParams } from "@tanstack/react-router";
import { useSite } from "../lib/site.ts";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { PageTitle } from "../ui/Panel.tsx";

const TABS = [
  { to: "/o/$orgId/sites/$siteId", label: "Overview", exact: true },
  { to: "/o/$orgId/sites/$siteId/incidents", label: "Incidents" },
  { to: "/o/$orgId/sites/$siteId/live", label: "Live" },
  { to: "/o/$orgId/sites/$siteId/visitors", label: "Visitors" },
  { to: "/o/$orgId/sites/$siteId/bots", label: "Bots" },
  { to: "/o/$orgId/sites/$siteId/logins", label: "Logins" },
  { to: "/o/$orgId/sites/$siteId/uptime", label: "Uptime" },
  { to: "/o/$orgId/sites/$siteId/scan", label: "Scan" },
  { to: "/o/$orgId/sites/$siteId/protection", label: "Protection" },
  { to: "/o/$orgId/sites/$siteId/connect", label: "Connect" },
  { to: "/o/$orgId/sites/$siteId/settings", label: "Settings" },
] as const;

/** Every page about one website: its name, ownership state and sections. */
export function SiteLayout() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId" });
  const site = useSite(orgId, siteId);
  if (site.isPending) return <Loading />;
  if (site.isError) return <ApiErrorView error={site.error} />;
  const s = site.data;

  return (
    <div className="animate-rise flex flex-col gap-6">
      <Link
        to="/o/$orgId"
        params={{ orgId }}
        className="self-start text-sm text-ink-soft hover:text-ink"
      >
        ← All websites
      </Link>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <PageTitle eyebrow="Website" title={s.domain} />
        <span
          className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${s.verifiedAt ? "bg-ok-wash" : "bg-attention-wash"}`}
        >
          {s.verifiedAt ? "Verified" : "Not verified"}
        </span>
      </div>
      <nav aria-label="Website sections" className="-mx-1 overflow-x-auto border-b border-rule">
        <ul className="flex min-w-max gap-1 px-1">
          {TABS.map((t) => (
            <li key={t.to}>
              <Link
                to={t.to}
                params={{ orgId, siteId }}
                activeOptions={{ exact: "exact" in t }}
                className="-mb-px inline-flex min-h-11 items-center border-b-2 border-transparent px-3 text-sm font-medium text-ink-soft hover:text-ink aria-[current=page]:border-ink aria-[current=page]:text-ink"
              >
                {t.label}
              </Link>
            </li>
          ))}
        </ul>
      </nav>
      <Outlet />
    </div>
  );
}
