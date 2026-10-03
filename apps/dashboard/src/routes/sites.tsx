import { Link, useParams } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { api, type Site } from "../lib/api.ts";
import { formatTime } from "../lib/format.ts";
import { useMode } from "../lib/prefs.ts";
import { useSession } from "../lib/session.ts";
import { Banner } from "../ui/Banner.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { EmptyState, PageTitle } from "../ui/Panel.tsx";

export function useSites(orgId: string) {
  return useQuery({
    queryKey: ["sites", orgId],
    queryFn: () => api<{ sites: Site[] }>(`/orgs/${orgId}/sites`).then((r) => r.sites),
  });
}

export function AddSiteLink({ orgId, children }: { orgId: string; children: string }) {
  return (
    <Link
      to="/o/$orgId/sites/new"
      params={{ orgId }}
      className="inline-flex min-h-11 items-center rounded-lg bg-ink px-4 font-medium text-paper shadow-raised transition-transform active:translate-y-px"
    >
      {children}
    </Link>
  );
}

function SiteCard({ orgId, site, expert }: { orgId: string; site: Site; expert: boolean }) {
  const added = formatTime(site.createdAt);
  return (
    <Link
      to="/o/$orgId/sites/$siteId"
      params={{ orgId, siteId: site.id }}
      className="flex h-full flex-col gap-3 rounded-2xl bg-paper-raised p-5 shadow-raised ring-1 ring-rule transition-[box-shadow,transform] hover:-translate-y-0.5 hover:ring-rule-strong"
    >
      <div className="flex items-start justify-between gap-3">
        <span className="font-mono text-[1.05rem] break-all text-ink">{site.domain}</span>
        <span
          className={`shrink-0 rounded-full px-2.5 py-0.5 text-xs font-medium ${site.verifiedAt ? "bg-ok-wash text-ink" : "bg-attention-wash text-ink"}`}
        >
          {site.verifiedAt ? "Verified" : "Not verified"}
        </span>
      </div>
      <p className="text-sm text-ink-soft">
        {site.verifiedAt
          ? "Waiting for its first visitors. Connection options arrive next."
          : "Confirm you own it to start monitoring."}
      </p>
      {expert ? (
        <dl className="mt-auto grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 border-t border-rule pt-3 font-mono text-xs text-ink-faint">
          <dt>ascii</dt>
          <dd className="truncate">{site.domainAscii}</dd>
          <dt>key</dt>
          <dd className="truncate">{site.publicKey}</dd>
          <dt>added</dt>
          <dd title={added.utc}>{added.text}</dd>
        </dl>
      ) : null}
    </Link>
  );
}

export function SitesPage() {
  const { orgId } = useParams({ from: "/o/$orgId" });
  const session = useSession();
  const [mode] = useMode();
  const sites = useSites(orgId);
  const membership = session.data?.memberships.find((m) => m.orgId === orgId);
  const canManage = membership?.role === "owner" || membership?.role === "admin";

  if (sites.isPending) return <Loading />;
  if (sites.isError) return <ApiErrorView error={sites.error} />;
  const list = sites.data;
  const unverified = list.filter((s) => !s.verifiedAt).length;

  return (
    <div className="animate-rise flex flex-col gap-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <PageTitle eyebrow={membership?.orgName ?? "Your sites"} title="Your websites" />
        {canManage && list.length > 0 ? (
          <AddSiteLink orgId={orgId}>Add a website</AddSiteLink>
        ) : null}
      </div>

      {list.length === 0 ? (
        <EmptyState
          title="Add your first website"
          action={canManage ? <AddSiteLink orgId={orgId}>Add a website</AddSiteLink> : undefined}
        >
          Each website you add gets its own health check, visitor map and attack log. It takes about
          five minutes and you don't need access to your server.
        </EmptyState>
      ) : (
        <>
          {unverified > 0 ? (
            <Banner
              tone="attention"
              title={`${unverified} ${unverified === 1 ? "site needs" : "sites need"} ownership confirmed`}
            >
              We only check websites you've proven you own.
            </Banner>
          ) : null}
          <ul className="grid gap-3 sm:grid-cols-2">
            {list.map((s) => (
              <li key={s.id}>
                <SiteCard orgId={orgId} site={s} expert={mode === "expert"} />
              </li>
            ))}
          </ul>
        </>
      )}
      {membership?.role === "owner" ? (
        <Link
          to="/o/$orgId/audit"
          params={{ orgId }}
          className="self-start text-sm text-ink-soft underline underline-offset-4 hover:text-ink"
        >
          View activity log
        </Link>
      ) : null}
    </div>
  );
}
