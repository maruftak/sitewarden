import { useState } from "react";
import { blockRules } from "@soc/detections";
import { ApiError } from "../lib/api.ts";
import { formatTime } from "../lib/format.ts";
import { isIp, useLists, useSecurityActions, type Incident } from "../lib/security.ts";
import { Banner } from "./Banner.tsx";
import { Button } from "./Button.tsx";
import { CopyField } from "./CopyField.tsx";
import { Panel } from "./Panel.tsx";

const DURATIONS = [
  { id: "24h", label: "for 24 hours" },
  { id: "7d", label: "for 7 days" },
  { id: "never", label: "until I remove it" },
] as const;

type Duration = (typeof DURATIONS)[number]["id"];

/** Written by Workers AI from the incident's own data; labelled as such (SPEC §11). */
export function AiNote({ text }: { text: string }) {
  return (
    <Panel className="flex flex-col gap-2">
      <p className="font-mono text-xs tracking-[0.14em] text-ink-faint uppercase">
        AI-written note
      </p>
      <p className="max-w-prose">{text}</p>
      <p className="text-xs text-ink-soft">
        An AI model wrote this from the incident's data. It can be wrong: check it against the
        details on this page.
      </p>
    </Panel>
  );
}

/**
 * Stop it: block the address here (enforced by the edge connector in block
 * mode), copy a rule for your own firewall, or export the indicators.
 */
export function IncidentResponse({
  orgId,
  siteId,
  incident: i,
  canManage,
}: {
  orgId: string;
  siteId: string;
  incident: Incident;
  canManage: boolean;
}) {
  const ip = isIp(i.attackerKey) ? i.attackerKey : null;
  const iocs = `/api/orgs/${orgId}/sites/${siteId}/incidents/${i.id}/iocs`;
  return (
    <Panel className="flex flex-col gap-4">
      <h3 className="text-lg font-semibold">Stop it</h3>
      {ip && canManage ? (
        <BlockControl orgId={orgId} siteId={siteId} ip={ip} incidentId={i.id} />
      ) : null}
      {ip ? <FirewallRules ip={ip} /> : null}
      <p className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
        <span className="text-ink-soft">Indicators for other tools:</span>
        <a href={`${iocs}?format=csv`} download className="underline underline-offset-4">
          Download CSV
        </a>
        <a href={`${iocs}?format=json`} download className="underline underline-offset-4">
          Download JSON
        </a>
      </p>
    </Panel>
  );
}

function BlockControl({
  orgId,
  siteId,
  ip,
  incidentId,
}: {
  orgId: string;
  siteId: string;
  ip: string;
  incidentId: string;
}) {
  const lists = useLists(orgId, siteId);
  const { addList, removeList } = useSecurityActions(orgId, siteId);
  const [duration, setDuration] = useState<Duration>("24h");
  const now = Date.now();
  const active = lists.data?.find(
    (e) =>
      e.kind === "block" &&
      e.match === "ip" &&
      e.value === ip.toLowerCase() &&
      (e.expiresAt === null || e.expiresAt > now),
  );
  const error = addList.error ?? removeList.error;

  if (lists.isPending) return null;
  return (
    <div className="flex flex-col gap-3">
      {active ? (
        <div className="flex flex-wrap items-center gap-3">
          <Banner
            tone="ok"
            title={`Blocked ${active.expiresAt ? `until ${formatTime(active.expiresAt).text}` : "until you remove it"}`}
          >
            <span className="font-mono">{ip}</span> gets a 403 on sites using our edge connector in
            block mode.
          </Banner>
          <Button
            variant="secondary"
            busy={removeList.isPending}
            onClick={() => removeList.mutate(active.id)}
          >
            Undo<span className="sr-only"> block of {ip}</span>
          </Button>
        </div>
      ) : (
        <div className="flex flex-wrap items-end gap-3">
          <label className="flex flex-col gap-1.5 text-sm font-medium">
            Block <span className="font-mono">{ip}</span>
            <select
              className="min-h-11 rounded-lg bg-paper-raised px-3 text-base text-ink ring-1 ring-rule-strong hover:ring-ink-faint focus:ring-2 focus:ring-focus focus:outline-none"
              value={duration}
              onChange={(e) => setDuration(e.target.value as Duration)}
            >
              {DURATIONS.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.label}
                </option>
              ))}
            </select>
          </label>
          <Button
            busy={addList.isPending}
            onClick={() =>
              addList.mutate({
                kind: "block",
                match: "ip",
                value: ip,
                expires: duration,
                reason: `Incident ${incidentId.slice(0, 8)}`,
              })
            }
          >
            Block this address
          </Button>
        </div>
      )}
      {error ? (
        <Banner
          tone="alert"
          title={error instanceof ApiError ? error.message : "That didn't save. Please try again."}
        />
      ) : null}
    </div>
  );
}

function FirewallRules({ ip }: { ip: string }) {
  const rules = blockRules(ip);
  if (!rules) return null;
  return (
    <details className="group rounded-xl bg-paper-sunk px-4 py-3">
      <summary className="cursor-pointer text-sm font-medium">
        Block it in your own firewall or server instead
      </summary>
      <div className="mt-3 flex flex-col gap-4">
        {rules.map((r) => (
          <CopyField key={r.id} label={r.label} value={r.text} />
        ))}
      </div>
    </details>
  );
}
