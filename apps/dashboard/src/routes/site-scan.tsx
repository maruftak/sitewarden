import { useParams } from "@tanstack/react-router";
import { ApiError } from "../lib/api.ts";
import { formatTime } from "../lib/format.ts";
import {
  SEVERITY_ORDER,
  useScanNow,
  useScans,
  type Finding,
  type Grade,
} from "../lib/operations.ts";
import { useMode } from "../lib/prefs.ts";
import { useSession } from "../lib/session.ts";
import { useSite } from "../lib/site.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { EmptyState, Panel } from "../ui/Panel.tsx";

const GRADE_TONE: Record<Grade, string> = {
  A: "bg-ok-wash",
  B: "bg-ok-wash",
  C: "bg-attention-wash",
  D: "bg-attention-wash",
  F: "bg-alert-wash",
};

const LEVEL: Record<Finding["severity"], string> = {
  critical: "Fix now",
  high: "Fix soon",
  medium: "Worth fixing",
  low: "Nice to fix",
  info: "For your information",
};

function FindingItem({ f }: { f: Finding }) {
  return (
    <li className="flex flex-col gap-1 py-3">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <span className="text-xs font-medium tracking-wide text-ink-soft uppercase">
          {LEVEL[f.severity]}
        </span>
        <span className="font-medium">{f.title}</span>
      </div>
      <p className="text-sm break-words text-ink-soft">{f.detail}</p>
      {f.fix ? <p className="text-sm">{f.fix}</p> : null}
    </li>
  );
}

export function SiteScanPage() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId/scan" });
  const scans = useScans(orgId, siteId);
  const scanNow = useScanNow(orgId, siteId);
  const site = useSite(orgId, siteId);
  const session = useSession();
  const [mode] = useMode();
  const role = session.data?.memberships.find((m) => m.orgId === orgId)?.role;
  const canScan = role !== undefined && role !== "viewer";

  if (scans.isPending) return <Loading />;
  if (scans.isError) return <ApiErrorView error={scans.error} />;
  const { latest, history, pending } = scans.data;
  const tz = site.data?.timezone;
  const findings = (latest?.findings ?? [])
    .filter((f) => f.id !== "headers")
    .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  const headers = latest?.findings.find((f) => f.id === "headers");

  const action = canScan ? (
    <div className="flex flex-wrap items-center gap-3">
      <Button
        variant={latest ? "secondary" : "primary"}
        busy={scanNow.isPending || pending}
        disabled={pending}
        onClick={() => scanNow.mutate()}
      >
        {pending ? "Scanning…" : "Scan now"}
      </Button>
      {pending ? (
        <span role="status" className="text-sm text-ink-soft">
          Usually done within a minute or two.
        </span>
      ) : null}
    </div>
  ) : null;

  return (
    <div className="flex flex-col gap-6">
      {scanNow.error ? (
        <Banner
          tone="alert"
          title={
            scanNow.error instanceof ApiError
              ? scanNow.error.message
              : "That didn't work. Try again."
          }
        />
      ) : null}
      {!latest ? (
        <EmptyState title="No scan yet" action={action ?? undefined}>
          A scan checks what any visitor's browser can see: security headers, https, files that
          shouldn't be public, cookie settings, software versions and your email security. It only
          makes normal requests, and runs every week on its own.
        </EmptyState>
      ) : (
        <>
          <Panel className="flex flex-wrap items-center gap-6">
            <div
              className={`flex size-20 items-center justify-center rounded-2xl text-4xl font-semibold ${GRADE_TONE[latest.grade]}`}
              aria-label={`Grade ${latest.grade}`}
            >
              {latest.grade}
            </div>
            <div className="flex flex-1 flex-col gap-1">
              <h2 className="text-lg font-semibold">Security grade {latest.grade}</h2>
              <p className="text-sm text-ink-soft">
                Score {latest.score} of 100, checked {formatTime(latest.ts, tz).text}.{" "}
                {findings.filter((f) => f.severity !== "info").length
                  ? "Fix the items below in order to raise it."
                  : "Nothing to fix. Well done."}
              </p>
            </div>
            {action}
          </Panel>
          {findings.length ? (
            <Panel className="flex flex-col">
              <h3 className="text-lg font-semibold">What we found</h3>
              <ul className="divide-y divide-rule">
                {findings.map((f) => (
                  <FindingItem key={f.id} f={f} />
                ))}
              </ul>
            </Panel>
          ) : null}
          {mode === "expert" ? (
            <>
              {headers ? (
                <Panel className="flex flex-col gap-2">
                  <h3 className="text-lg font-semibold">Response headers</h3>
                  <pre className="overflow-x-auto rounded-lg bg-paper-sunk p-3 font-mono text-xs break-all whitespace-pre-wrap">
                    {headers.detail}
                  </pre>
                </Panel>
              ) : null}
              <Panel className="flex flex-col gap-2">
                <h3 className="text-lg font-semibold">History</h3>
                <ol className="flex flex-col divide-y divide-rule text-sm">
                  {history.map((h) => (
                    <li key={h.ts} className="flex gap-4 py-2">
                      <span className="w-44 text-ink-soft">{formatTime(h.ts, tz).text}</span>
                      <span className="font-medium">{h.grade}</span>
                      <span className="text-ink-soft">{h.score}</span>
                    </li>
                  ))}
                </ol>
              </Panel>
            </>
          ) : null}
        </>
      )}
    </div>
  );
}
