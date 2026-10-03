import { Link, useParams } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { api, type AuditEntry } from "../lib/api.ts";
import { auditLabel, formatTime } from "../lib/format.ts";
import { useMode } from "../lib/prefs.ts";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { EmptyState, PageTitle, Panel } from "../ui/Panel.tsx";

export function AuditPage() {
  const { orgId } = useParams({ from: "/o/$orgId/audit" });
  const [mode] = useMode();
  const log = useQuery({
    queryKey: ["audit", orgId],
    queryFn: () => api<{ entries: AuditEntry[] }>(`/orgs/${orgId}/audit`).then((r) => r.entries),
  });

  if (log.isPending) return <Loading />;
  if (log.isError) return <ApiErrorView error={log.error} />;

  return (
    <div className="animate-rise flex flex-col gap-8">
      <Link
        to="/o/$orgId"
        params={{ orgId }}
        className="self-start text-sm text-ink-soft hover:text-ink"
      >
        ← All websites
      </Link>
      <PageTitle eyebrow="Owners only" title="Activity log">
        Every change to settings, keys and websites in this organisation, newest first.
      </PageTitle>
      {log.data.length === 0 ? (
        <EmptyState title="Nothing yet">
          Changes you and your team make will be listed here.
        </EmptyState>
      ) : (
        <Panel className="p-0 sm:p-0">
          <ol className="divide-y divide-rule">
            {log.data.map((e) => {
              const t = formatTime(e.ts);
              return (
                <li
                  key={e.id}
                  className="flex flex-col gap-1 px-5 py-4 sm:flex-row sm:items-baseline sm:gap-6 sm:px-6"
                >
                  <time
                    dateTime={new Date(e.ts).toISOString()}
                    title={t.utc}
                    className="shrink-0 font-mono text-xs text-ink-faint sm:w-44"
                  >
                    {t.text}
                  </time>
                  <span className="flex-1">{auditLabel(e.action)}</span>
                  {mode === "expert" ? (
                    <span className="font-mono text-xs break-all text-ink-faint">
                      {e.action} · {e.target ?? "-"} · {e.ip ?? "-"} · actor {e.actorId}
                    </span>
                  ) : null}
                </li>
              );
            })}
          </ol>
        </Panel>
      )}
    </div>
  );
}
