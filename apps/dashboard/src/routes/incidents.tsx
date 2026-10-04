import { useParams } from "@tanstack/react-router";
import { useOrgIncidents, useSiteIncidents } from "../lib/security.ts";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { IncidentList } from "../ui/IncidentList.tsx";
import { PageTitle } from "../ui/Panel.tsx";

const EMPTY = {
  title: "No open incidents",
  body: "When something attacks your websites, it appears here, grouped by attacker, with what to do about it. Attacks are only visible with the Cloudflare connector or a server SDK.",
};

/** Every site in the workspace, highest risk first. */
export function OrgIncidentsPage() {
  const { orgId } = useParams({ from: "/o/$orgId/incidents" });
  const incidents = useOrgIncidents(orgId);
  return (
    <div className="animate-rise flex flex-col gap-6">
      <PageTitle eyebrow="All websites" title="Incidents" />
      {incidents.isPending ? (
        <Loading />
      ) : incidents.isError ? (
        <ApiErrorView error={incidents.error} />
      ) : (
        <IncidentList orgId={orgId} incidents={incidents.data} showSite empty={EMPTY} />
      )}
    </div>
  );
}

export function SiteIncidentsPage() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId/incidents" });
  const incidents = useSiteIncidents(orgId, siteId);
  if (incidents.isPending) return <Loading />;
  if (incidents.isError) return <ApiErrorView error={incidents.error} />;
  return <IncidentList orgId={orgId} incidents={incidents.data} empty={EMPTY} />;
}
