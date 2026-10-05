import { useState, type FormEvent } from "react";
import { useParams } from "@tanstack/react-router";
import { ApiError } from "../lib/api.ts";
import { formatTime } from "../lib/format.ts";
import { useMode } from "../lib/prefs.ts";
import {
  useLists,
  useRules,
  useSecurityActions,
  type ListEntry,
  type RuleRow,
} from "../lib/security.ts";
import { useCanManage } from "../lib/site.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { Field } from "../ui/Field.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { Panel } from "../ui/Panel.tsx";
import { SeverityBadge } from "../ui/SeverityBadge.tsx";

const MATCH_LABEL: Record<ListEntry["match"], string> = {
  ip: "IP address",
  cidr: "IP range (CIDR)",
  asn: "Network (ASN)",
  country: "Country code",
  user_agent: "User agent contains",
};

function Select({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: [string, string][];
}) {
  return (
    <label className="flex flex-col gap-1.5 text-sm font-medium">
      {label}
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="min-h-11 rounded-lg bg-paper-raised px-3 font-normal ring-1 ring-rule-strong focus:ring-2 focus:ring-focus focus:outline-none"
      >
        {options.map(([v, l]) => (
          <option key={v} value={v}>
            {l}
          </option>
        ))}
      </select>
    </label>
  );
}

function Lists({
  orgId,
  siteId,
  canManage,
}: {
  orgId: string;
  siteId: string;
  canManage: boolean;
}) {
  const lists = useLists(orgId, siteId);
  const { addList, removeList } = useSecurityActions(orgId, siteId);
  const [kind, setKind] = useState<ListEntry["kind"]>("allow");
  const [match, setMatch] = useState<ListEntry["match"]>("ip");
  const [value, setValue] = useState("");
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState("never");

  function submit(e: FormEvent) {
    e.preventDefault();
    addList.mutate(
      { kind, match, value, reason: reason || undefined, expires },
      {
        onSuccess: () => {
          setValue("");
          setReason("");
        },
      },
    );
  }

  return (
    <Panel className="flex flex-col gap-5">
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">Allow and block lists</h2>
        <p className="text-sm text-ink-soft">
          Allowed sources never raise alerts (your office, your own monitoring). Blocked sources are
          refused by the Cloudflare connector once blocking is on.
        </p>
      </div>
      {canManage ? (
        <form onSubmit={submit} className="grid gap-3 sm:grid-cols-2" noValidate>
          <Select
            label="List"
            value={kind}
            onChange={(v) => setKind(v as ListEntry["kind"])}
            options={[
              ["allow", "Allow (never alert)"],
              ["block", "Block"],
            ]}
          />
          <Select
            label="Match"
            value={match}
            onChange={(v) => setMatch(v as ListEntry["match"])}
            options={Object.entries(MATCH_LABEL) as [string, string][]}
          />
          <Field label="Value" mono value={value} onChange={(e) => setValue(e.target.value)} />
          <Select
            label="For"
            value={expires}
            onChange={setExpires}
            options={[
              ["1h", "1 hour"],
              ["24h", "24 hours"],
              ["7d", "7 days"],
              ["never", "Until removed"],
            ]}
          />
          <Field
            label="Reason (optional)"
            className="sm:col-span-2"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
          <Button
            type="submit"
            className="self-start"
            busy={addList.isPending}
            disabled={!value.trim()}
          >
            Add to list
          </Button>
          {addList.error ? (
            <div className="sm:col-span-2">
              <Banner
                tone="alert"
                title={
                  addList.error instanceof ApiError ? addList.error.message : "That didn't save."
                }
              />
            </div>
          ) : null}
        </form>
      ) : null}
      {lists.isPending ? (
        <Loading />
      ) : lists.isError ? (
        <ApiErrorView error={lists.error} />
      ) : lists.data.length === 0 ? (
        <p className="text-sm text-ink-soft">Nothing on either list yet.</p>
      ) : (
        <ul className="flex flex-col divide-y divide-rule">
          {lists.data.map((e) => (
            <li key={e.id} className="flex flex-wrap items-center gap-3 py-2 text-sm">
              <span
                className={`rounded-full px-2 py-0.5 text-xs font-medium ${e.kind === "allow" ? "bg-ok-wash" : "bg-alert-wash"}`}
              >
                {e.kind === "allow" ? "Allowed" : "Blocked"}
              </span>
              <span className="text-ink-soft">{MATCH_LABEL[e.match]}</span>
              <span className="font-mono break-all">{e.value}</span>
              {e.reason ? <span className="text-ink-soft">— {e.reason}</span> : null}
              <span className="ml-auto text-xs text-ink-soft">
                {e.expiresAt ? `until ${formatTime(e.expiresAt).text}` : "no expiry"}
              </span>
              {canManage ? (
                <Button
                  variant="quiet"
                  className="min-h-9"
                  busy={removeList.isPending}
                  onClick={() => removeList.mutate(e.id)}
                >
                  Remove<span className="sr-only"> {e.value}</span>
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

const AUTO_BLOCK = [
  { hours: 0, label: "Off" },
  { hours: 1, label: "for 1 hour" },
  { hours: 24, label: "for 24 hours" },
  { hours: 168, label: "for 7 days" },
  { hours: 720, label: "for 30 days" },
] as const;

/** Only the values that differ from the rule's defaults: a save replaces all of them. */
function overrides(rule: RuleRow): Record<string, number> {
  return Object.fromEntries(Object.entries(rule.params).filter(([k, v]) => rule.defaults[k] !== v));
}

function RuleItem({
  rule,
  orgId,
  siteId,
  canManage,
  expert,
}: {
  rule: RuleRow;
  orgId: string;
  siteId: string;
  canManage: boolean;
  expert: boolean;
}) {
  const { putRule } = useSecurityActions(orgId, siteId);
  const [params, setParams] = useState(rule.params);
  const tunable = Object.keys(rule.defaults).filter((k) => k !== "autoBlockHours");
  const canAutoBlock = "autoBlockHours" in rule.defaults;
  return (
    <li className="flex flex-col gap-2 py-3">
      <div className="flex flex-wrap items-center gap-3">
        <label className="flex flex-1 items-center gap-3">
          <input
            type="checkbox"
            className="size-4 accent-ink"
            checked={rule.enabled}
            disabled={!canManage || putRule.isPending || rule.kind === "modifier"}
            onChange={(e) =>
              putRule.mutate({
                ruleId: rule.id,
                enabled: e.target.checked,
                params: overrides(rule),
              })
            }
          />
          <span className="font-medium">{rule.name}</span>
          {expert ? <span className="font-mono text-xs text-ink-soft">{rule.id}</span> : null}
        </label>
        <SeverityBadge severity={rule.severity} />
      </div>
      <p className="text-sm text-ink-soft">{rule.explain}</p>
      {canAutoBlock && canManage ? (
        <label className="flex flex-wrap items-center gap-2 text-sm">
          Block the source automatically
          <select
            className="min-h-9 rounded-md bg-paper-raised px-2 text-ink ring-1 ring-rule-strong"
            value={rule.params.autoBlockHours ?? 0}
            disabled={putRule.isPending}
            onChange={(e) =>
              putRule.mutate({
                ruleId: rule.id,
                enabled: rule.enabled,
                params: { ...overrides(rule), autoBlockHours: Number(e.target.value) },
              })
            }
          >
            {AUTO_BLOCK.map((o) => (
              <option key={o.hours} value={o.hours}>
                {o.label}
              </option>
            ))}
          </select>
          <span className="sr-only"> for {rule.name}</span>
        </label>
      ) : null}
      {expert && canManage && tunable.length ? (
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            putRule.mutate({
              ruleId: rule.id,
              enabled: rule.enabled,
              params: { ...overrides(rule), ...params },
            });
          }}
        >
          {tunable.map((k) => (
            <Field
              key={k}
              label={k}
              type="number"
              min={1}
              className="w-36"
              mono
              value={params[k] ?? ""}
              onChange={(e) => setParams({ ...params, [k]: Number(e.target.value) })}
            />
          ))}
          <Button type="submit" variant="secondary" busy={putRule.isPending}>
            Save<span className="sr-only"> {rule.name} settings</span>
          </Button>
        </form>
      ) : null}
    </li>
  );
}

export function SiteProtectionPage() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId/protection" });
  const rules = useRules(orgId, siteId);
  const canManage = useCanManage(orgId);
  const [mode] = useMode();
  return (
    <div className="flex flex-col gap-6">
      <Lists orgId={orgId} siteId={siteId} canManage={canManage} />
      <Panel className="flex flex-col gap-2">
        <h2 className="text-lg font-semibold">Detection rules</h2>
        <p className="text-sm text-ink-soft">
          All 30 rules are on by default. Turn one off if it doesn't suit your site; in Expert mode
          you can tune its thresholds.
        </p>
        {rules.isPending ? (
          <Loading />
        ) : rules.isError ? (
          <ApiErrorView error={rules.error} />
        ) : (
          <ul className="divide-y divide-rule">
            {rules.data.map((r) => (
              <RuleItem
                key={`${r.id}-${r.enabled}-${JSON.stringify(r.params)}`}
                rule={r}
                orgId={orgId}
                siteId={siteId}
                canManage={canManage}
                expert={mode === "expert"}
              />
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
