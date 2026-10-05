import { formatCount } from "../lib/format.ts";
import { useUsage } from "../lib/operations.ts";
import { Banner } from "../ui/Banner.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";

/** The platform operator's view of today's free-tier usage (SPEC §16). */
export function AdminUsagePage() {
  const usage = useUsage();
  if (usage.isPending) return <Loading />;
  if (usage.isError) return <ApiErrorView error={usage.error} />;
  const u = usage.data;
  return (
    <div className="animate-rise flex flex-col gap-8">
      <PageTitle eyebrow="Operator" title="Free-tier usage">
        Today ({u.day}, UTC) against Cloudflare's free limits. Warnings go out at 70% and 90%.
      </PageTitle>
      {u.budgetGuard ? (
        <Banner tone="attention" title="The write-budget guard has tripped today">
          {formatCount(Number(u.budgetGuard))} database rows written by site monitors; free sites
          are sampled at 25% until midnight UTC.
        </Banner>
      ) : null}
      {!u.configured ? (
        <Banner tone="info" title="Usage figures need a Cloudflare API token">
          Set CF_ACCOUNT_ID and CF_API_TOKEN (Analytics read) on the API Worker.
        </Banner>
      ) : (
        <Panel className="flex flex-col gap-4">
          {u.warning ? (
            <Banner
              tone={u.warning >= 90 ? "alert" : "attention"}
              title={`Past ${u.warning}% of a free limit`}
            />
          ) : null}
          <ul className="flex flex-col gap-4">
            {u.lines.map((l) => (
              <li key={l.key} className="flex flex-col gap-1">
                <div className="flex flex-wrap justify-between gap-2 text-sm">
                  <span className="font-medium">{l.label}</span>
                  <span className="tabular-nums text-ink-soft">
                    {formatCount(l.used)} of {formatCount(l.limit)} ({l.percent}%)
                  </span>
                </div>
                <div
                  role="meter"
                  aria-label={l.label}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={Math.min(100, l.percent)}
                  className="h-2 overflow-hidden rounded-full bg-paper-sunk"
                >
                  <div
                    className={`h-full rounded-full ${l.percent >= 90 ? "bg-alert" : l.percent >= 70 ? "bg-attention" : "bg-ok"}`}
                    style={{ width: `${Math.min(100, l.percent)}%` }}
                  />
                </div>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </div>
  );
}
