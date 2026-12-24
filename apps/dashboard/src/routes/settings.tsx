import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { ApiError } from "../lib/api.ts";
import { formatTime } from "../lib/format.ts";
import { SEVERITY_LABEL, type Severity } from "../lib/security.ts";
import { useRefreshSession, useSession } from "../lib/session.ts";
import {
  CHANNEL_LABEL,
  minutesToTime,
  ROLE_EXPLAIN,
  ROLE_LABEL,
  timeToMinutes,
  timeZones,
  useChannelActions,
  useChannels,
  useInvitations,
  useMembers,
  useTeamActions,
  type Channel,
  type ChannelType,
  type Role,
} from "../lib/settings.ts";
import { useCanManage } from "../lib/site.ts";
import { GeneralSection } from "./settings-general.tsx";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { CopyField } from "../ui/CopyField.tsx";
import { Field } from "../ui/Field.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { EmptyState, PageTitle, Panel } from "../ui/Panel.tsx";
import { Tabs } from "../ui/Tabs.tsx";

const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];
const ROLES: Role[] = ["owner", "admin", "analyst", "viewer"];

const errorText = (err: unknown) =>
  err instanceof ApiError ? err.message : err ? "Something went wrong. Please try again." : null;

const SELECT =
  "min-h-11 rounded-lg bg-paper-raised px-3 text-base text-ink ring-1 ring-rule-strong hover:ring-ink-faint focus:ring-2 focus:ring-focus focus:outline-none";

const TARGET: Record<
  ChannelType,
  {
    key: string;
    label: string;
    placeholder: string;
    hint: string;
    inputMode?: "email" | "url" | "numeric";
  }
> = {
  email: {
    key: "to",
    label: "Email address",
    placeholder: "alerts@example.com",
    hint: "A shared inbox works well, so alerts don't depend on one person.",
    inputMode: "email",
  },
  slack: {
    key: "url",
    label: "Slack webhook address",
    placeholder: "https://hooks.slack.com/services/…",
    hint: "In Slack: Apps → Incoming Webhooks → Add to a channel, then copy the webhook URL.",
    inputMode: "url",
  },
  discord: {
    key: "url",
    label: "Discord webhook address",
    placeholder: "https://discord.com/api/webhooks/…",
    hint: "In Discord: Server settings → Integrations → Webhooks → New webhook → Copy webhook URL.",
    inputMode: "url",
  },
  telegram: {
    key: "chatId",
    label: "Telegram chat id",
    placeholder: "123456789",
    hint: "Send /start to this service's Telegram bot first, or it can't message you. For a group, add the bot and use the group's id.",
    inputMode: "numeric",
  },
  webhook: {
    key: "url",
    label: "Your HTTPS endpoint",
    placeholder: "https://example.com/hooks/security",
    hint: "We POST JSON signed with an X-SiteWarden-Signature header. You get the signing secret after this step.",
    inputMode: "url",
  },
};

export function SettingsPage() {
  const { orgId } = useParams({ from: "/o/$orgId/settings" });
  const session = useSession();
  const canManage = useCanManage(orgId);
  const orgName = session.data?.memberships.find((m) => m.orgId === orgId)?.orgName;
  const [tab, setTab] = useState<"alerts" | "team" | "general">("alerts");
  const owner = session.data?.memberships.find((m) => m.orgId === orgId)?.role === "owner";
  return (
    <div className="animate-rise flex flex-col gap-8">
      <Link
        to="/o/$orgId"
        params={{ orgId }}
        className="self-start text-sm text-ink-soft hover:text-ink"
      >
        ← All websites
      </Link>
      <PageTitle eyebrow={orgName ?? "Workspace"} title="Settings">
        Where we tell you about attacks, and who works on them with you.
      </PageTitle>
      {canManage ? (
        <Tabs
          label="Settings sections"
          value={tab}
          onChange={setTab}
          tabs={[
            { id: "alerts", label: "Alerts", content: <AlertsSection orgId={orgId} /> },
            { id: "team", label: "Team", content: <TeamSection orgId={orgId} /> },
            {
              id: "general",
              label: "Workspace",
              content: <GeneralSection orgId={orgId} owner={owner} />,
            },
          ]}
        />
      ) : (
        <TeamSection orgId={orgId} />
      )}
    </div>
  );
}

function AlertsSection({ orgId }: { orgId: string }) {
  const channels = useChannels(orgId);
  if (channels.isPending) return <Loading />;
  if (channels.isError) return <ApiErrorView error={channels.error} />;
  const list = channels.data.channels;
  return (
    <div className="flex flex-col gap-6">
      <p className="max-w-prose text-ink-soft">
        High and critical attacks reach you within a minute. Medium ones wait for a daily digest so
        your phone stays quiet. Every new place gets a 6-digit code first, so we know it's really
        yours.
      </p>
      {list.length === 0 ? (
        <EmptyState title="No alerts set up yet">
          Add an email address or a chat app below. Until then, attacks only show up here in the
          dashboard.
        </EmptyState>
      ) : (
        <ul className="flex flex-col gap-4">
          {list.map((c) => (
            <li key={c.id}>
              <ChannelCard orgId={orgId} channel={c} />
            </li>
          ))}
        </ul>
      )}
      <AddChannel orgId={orgId} telegram={channels.data.telegram} />
    </div>
  );
}

function StatusPill({ channel }: { channel: Channel }) {
  const [text, tone] = !channel.verified
    ? ["Waiting for code", "bg-attention-wash"]
    : !channel.enabled
      ? ["Paused", "bg-paper-sunk"]
      : ["On", "bg-ok-wash"];
  return <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${tone}`}>{text}</span>;
}

function ChannelCard({ orgId, channel: c }: { orgId: string; channel: Channel }) {
  const actions = useChannelActions(orgId);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const title = c.name || c.target;
  return (
    <Panel className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="font-mono text-xs tracking-[0.14em] text-ink-soft uppercase">
          {CHANNEL_LABEL[c.type]}
        </span>
        <h3 className="min-w-0 font-semibold break-all">{title}</h3>
        <StatusPill channel={c} />
        {c.name ? (
          <span className="font-mono text-sm break-all text-ink-soft">{c.target}</span>
        ) : null}
      </div>
      {c.verified ? (
        <Routing orgId={orgId} channel={c} />
      ) : (
        <VerifyChannel orgId={orgId} channel={c} />
      )}
      <div className="flex flex-wrap items-center gap-2 border-t border-rule pt-4">
        {c.verified ? (
          <Button
            variant="secondary"
            busy={actions.test.isPending}
            onClick={() => actions.test.mutate(c.id)}
          >
            Send a test<span className="sr-only"> to {title}</span>
          </Button>
        ) : null}
        {confirmRemove ? (
          <>
            <span className="text-sm text-ink-soft">Stop sending alerts here?</span>
            <Button
              variant="danger"
              busy={actions.remove.isPending}
              onClick={() => actions.remove.mutate(c.id)}
            >
              Yes, remove
            </Button>
            <Button variant="quiet" onClick={() => setConfirmRemove(false)}>
              Keep it
            </Button>
          </>
        ) : (
          <Button variant="quiet" onClick={() => setConfirmRemove(true)}>
            Remove<span className="sr-only"> {title}</span>
          </Button>
        )}
        {actions.test.isSuccess ? (
          <span role="status" className="text-sm text-ink-soft">
            Test sent. It should arrive within a minute.
          </span>
        ) : null}
      </div>
      {actions.test.error || actions.remove.error ? (
        <Banner tone="alert" title={errorText(actions.test.error ?? actions.remove.error) ?? ""} />
      ) : null}
    </Panel>
  );
}

function VerifyChannel({ orgId, channel: c }: { orgId: string; channel: Channel }) {
  const actions = useChannelActions(orgId);
  const [code, setCode] = useState("");
  function submit(e: FormEvent) {
    e.preventDefault();
    actions.verify.mutate({ channelId: c.id, code: code.trim() });
  }
  return (
    <form onSubmit={submit} className="flex flex-col gap-3" noValidate>
      <p className="text-sm text-ink-soft">
        We sent a 6-digit code to <span className="font-mono break-all">{c.target}</span>. It
        expires after 30 minutes.
      </p>
      <div className="flex flex-wrap items-end gap-3">
        <Field
          label="Code"
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={6}
          mono
          className="w-40"
          value={code}
          onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
          error={errorText(actions.verify.error)}
        />
        <Button type="submit" busy={actions.verify.isPending} disabled={code.length !== 6}>
          Confirm
        </Button>
        <Button
          type="button"
          variant="quiet"
          busy={actions.resend.isPending}
          onClick={() => actions.resend.mutate(c.id)}
        >
          Send a new code
        </Button>
      </div>
      {actions.resend.isSuccess ? (
        <p role="status" className="text-sm text-ink-soft">
          New code sent. The old one no longer works.
        </p>
      ) : null}
      {actions.resend.error ? (
        <Banner tone="alert" title={errorText(actions.resend.error) ?? ""} />
      ) : null}
    </form>
  );
}

function Routing({ orgId, channel: c }: { orgId: string; channel: Channel }) {
  const actions = useChannelActions(orgId);
  const [minSeverity, setMinSeverity] = useState<Severity>(c.minSeverity);
  const [digest, setDigest] = useState(c.digest);
  const [quiet, setQuiet] = useState(c.quietStart !== null);
  const [start, setStart] = useState(minutesToTime(c.quietStart ?? 22 * 60));
  const [end, setEnd] = useState(minutesToTime(c.quietEnd ?? 7 * 60));
  const [timezone, setTimezone] = useState(c.timezone);
  const [enabled, setEnabled] = useState(c.enabled);
  const zones = timeZones();
  function submit(e: FormEvent) {
    e.preventDefault();
    actions.update.mutate({
      channelId: c.id,
      routing: {
        minSeverity,
        digest,
        enabled,
        timezone,
        quietStart: quiet ? timeToMinutes(start) : null,
        quietEnd: quiet ? timeToMinutes(end) : null,
      },
    });
  }
  return (
    <form onSubmit={submit} className="flex flex-col gap-4">
      <div className="grid gap-4 sm:grid-cols-2">
        <label className="flex flex-col gap-1.5 text-sm font-medium">
          Send at once from
          <select
            className={SELECT}
            value={minSeverity}
            onChange={(e) => setMinSeverity(e.target.value as Severity)}
          >
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {SEVERITY_LABEL[s]} and above
              </option>
            ))}
          </select>
        </label>
        <label className="flex flex-col gap-1.5 text-sm font-medium">
          Time zone
          <select className={SELECT} value={timezone} onChange={(e) => setTimezone(e.target.value)}>
            {zones.map((z) => (
              <option key={z} value={z}>
                {z.replace(/_/g, " ")}
              </option>
            ))}
          </select>
        </label>
      </div>
      <label className="flex items-start gap-2 text-sm">
        <input
          type="checkbox"
          className="mt-0.5 size-4 accent-ink"
          checked={digest}
          onChange={(e) => setDigest(e.target.checked)}
        />
        <span>Send a daily digest of medium ones below that</span>
      </label>
      <fieldset className="flex flex-col gap-3">
        <legend className="sr-only">Quiet hours</legend>
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5 size-4 accent-ink"
            checked={quiet}
            onChange={(e) => setQuiet(e.target.checked)}
          />
          <span>Quiet hours (critical alerts still come through)</span>
        </label>
        {quiet ? (
          <div className="flex flex-wrap gap-3 pl-6">
            <Field
              label="From"
              type="time"
              className="w-36"
              value={start}
              onChange={(e) => setStart(e.target.value)}
            />
            <Field
              label="Until"
              type="time"
              className="w-36"
              value={end}
              onChange={(e) => setEnd(e.target.value)}
            />
          </div>
        ) : null}
      </fieldset>
      <label className="flex items-start gap-2 text-sm">
        <input
          type="checkbox"
          className="mt-0.5 size-4 accent-ink"
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
        <span>Send alerts here</span>
      </label>
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" variant="secondary" busy={actions.update.isPending}>
          Save<span className="sr-only"> alert settings for {c.name || c.target}</span>
        </Button>
        {actions.update.isSuccess ? (
          <span role="status" className="text-sm text-ink-soft">
            Saved
          </span>
        ) : null}
      </div>
      {actions.update.error ? (
        <Banner tone="alert" title={errorText(actions.update.error) ?? ""} />
      ) : null}
    </form>
  );
}

function AddChannel({ orgId, telegram }: { orgId: string; telegram: boolean }) {
  const actions = useChannelActions(orgId);
  const types = (Object.keys(CHANNEL_LABEL) as ChannelType[]).filter(
    (t) => t !== "telegram" || telegram,
  );
  const [type, setType] = useState<ChannelType>("email");
  const [target, setTarget] = useState("");
  const [name, setName] = useState("");
  const [secret, setSecret] = useState<string | null>(null);
  const spec = TARGET[type];
  function submit(e: FormEvent) {
    e.preventDefault();
    setSecret(null);
    actions.create.mutate(
      { type, config: { [spec.key]: target.trim() }, name: name.trim() || undefined },
      {
        onSuccess: (r) => {
          setTarget("");
          setName("");
          setSecret(r.webhookSecret ?? null);
        },
      },
    );
  }
  return (
    <Panel className="flex flex-col gap-5">
      <h3 className="text-lg font-semibold">Add a place for alerts</h3>
      {secret ? (
        <div className="flex flex-col gap-3">
          <Banner tone="attention" title="Copy your signing secret now">
            We show it once. Your endpoint uses it to check each request really came from us.
          </Banner>
          <CopyField label="Webhook signing secret" value={secret} secret />
          <p className="text-sm text-ink-soft">
            Each request has <code className="font-mono">X-SiteWarden-Signature: t=…,v1=…</code>.
            Compute HMAC-SHA256 of <code className="font-mono">t + "." + body</code> with this
            secret and compare it to v1. The first request carries your 6-digit code.
          </p>
        </div>
      ) : null}
      <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
        <label className="flex flex-col gap-1.5 text-sm font-medium sm:max-w-xs">
          Where
          <select
            className={SELECT}
            value={type}
            onChange={(e) => {
              setType(e.target.value as ChannelType);
              setTarget("");
            }}
          >
            {types.map((t) => (
              <option key={t} value={t}>
                {CHANNEL_LABEL[t]}
              </option>
            ))}
          </select>
        </label>
        <Field
          label={spec.label}
          placeholder={spec.placeholder}
          inputMode={spec.inputMode}
          type={type === "email" ? "email" : "text"}
          mono={type !== "email"}
          hint={spec.hint}
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          error={errorText(actions.create.error)}
        />
        <Field
          label="Name (optional)"
          placeholder="e.g. Night shift"
          maxLength={60}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <Button
          type="submit"
          className="self-start"
          busy={actions.create.isPending}
          disabled={!target.trim()}
        >
          Send a code
        </Button>
      </form>
    </Panel>
  );
}

function TeamSection({ orgId }: { orgId: string }) {
  const session = useSession();
  const role = session.data?.memberships.find((m) => m.orgId === orgId)?.role;
  const canInvite = role === "owner" || role === "admin";
  const members = useMembers(orgId);
  const invitations = useInvitations(orgId, canInvite);
  if (members.isPending) return <Loading />;
  if (members.isError) return <ApiErrorView error={members.error} />;
  return (
    <div className="flex flex-col gap-6">
      <Panel className="p-0 sm:p-0">
        <h3 className="px-5 pt-5 text-lg font-semibold sm:px-6">
          Team <span className="text-ink-soft">({members.data.length})</span>
        </h3>
        <ul className="divide-y divide-rule">
          {members.data.map((m) => (
            <MemberRow key={m.userId} orgId={orgId} member={m} myRole={role} />
          ))}
        </ul>
      </Panel>
      {canInvite ? (
        <>
          <InviteForm orgId={orgId} owner={role === "owner"} />
          {invitations.data?.length ? (
            <Panel className="flex flex-col gap-3">
              <h3 className="text-lg font-semibold">Waiting to join</h3>
              <ul className="divide-y divide-rule">
                {invitations.data.map((inv) => (
                  <InvitationRow key={inv.id} orgId={orgId} invitation={inv} />
                ))}
              </ul>
            </Panel>
          ) : null}
        </>
      ) : null}
    </div>
  );
}

function MemberRow({
  orgId,
  member: m,
  myRole,
}: {
  orgId: string;
  member: { userId: string; email: string; role: Role; you: boolean };
  myRole?: Role;
}) {
  const actions = useTeamActions(orgId);
  const navigate = useNavigate();
  const refreshSession = useRefreshSession();
  const canRemove =
    m.you ||
    myRole === "owner" ||
    (myRole === "admin" && (m.role === "analyst" || m.role === "viewer"));
  const error = errorText(actions.setRole.error ?? actions.remove.error);
  function remove() {
    actions.remove.mutate(m.userId, {
      onSuccess: async () => {
        if (!m.you) return;
        await refreshSession();
        await navigate({ to: "/" });
      },
    });
  }
  return (
    <li className="flex flex-col gap-2 px-5 py-4 sm:px-6">
      <div className="flex flex-wrap items-center gap-3">
        <span className="min-w-0 flex-1 break-all">
          {m.email}
          {m.you ? <span className="text-ink-soft"> (you)</span> : null}
        </span>
        {myRole === "owner" ? (
          <label className="text-sm">
            <span className="sr-only">Role for {m.email}</span>
            <select
              className={SELECT}
              value={m.role}
              disabled={actions.setRole.isPending}
              onChange={(e) =>
                actions.setRole.mutate({ userId: m.userId, role: e.target.value as Role })
              }
            >
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {ROLE_LABEL[r]}
                </option>
              ))}
            </select>
          </label>
        ) : (
          <span className="text-sm text-ink-soft">{ROLE_LABEL[m.role]}</span>
        )}
        {canRemove ? (
          <Button variant="quiet" busy={actions.remove.isPending} onClick={remove}>
            {m.you ? "Leave" : "Remove"}
            <span className="sr-only"> {m.you ? "this workspace" : m.email}</span>
          </Button>
        ) : null}
      </div>
      {error ? (
        <p role="alert" className="text-sm font-medium text-alert">
          {error}
        </p>
      ) : null}
    </li>
  );
}

function InviteForm({ orgId, owner }: { orgId: string; owner: boolean }) {
  const actions = useTeamActions(orgId);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("analyst");
  const allowed = owner ? ROLES : ROLES.filter((r) => r === "analyst" || r === "viewer");
  function submit(e: FormEvent) {
    e.preventDefault();
    actions.invite.mutate({ email: email.trim(), role }, { onSuccess: () => setEmail("") });
  }
  return (
    <Panel className="flex flex-col gap-4">
      <h3 className="text-lg font-semibold">Invite someone</h3>
      <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
        <div className="grid gap-4 sm:grid-cols-[2fr_1fr]">
          <Field
            label="Their email address"
            type="email"
            inputMode="email"
            autoComplete="off"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            error={errorText(actions.invite.error)}
          />
          <label className="flex flex-col gap-1.5 text-sm font-medium">
            Role
            <select
              className={SELECT}
              value={role}
              onChange={(e) => setRole(e.target.value as Role)}
            >
              {allowed.map((r) => (
                <option key={r} value={r}>
                  {ROLE_LABEL[r]}
                </option>
              ))}
            </select>
          </label>
        </div>
        <p className="text-sm text-ink-soft">{ROLE_EXPLAIN[role]}</p>
        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" busy={actions.invite.isPending} disabled={!email.trim()}>
            Send invitation
          </Button>
          {actions.invite.isSuccess ? (
            <span role="status" className="text-sm text-ink-soft">
              Sent. The link works for 7 days.
            </span>
          ) : null}
        </div>
      </form>
    </Panel>
  );
}

function InvitationRow({
  orgId,
  invitation: inv,
}: {
  orgId: string;
  invitation: { id: string; email: string; role: Role; expiresAt: number };
}) {
  const actions = useTeamActions(orgId);
  return (
    <li className="flex flex-wrap items-center gap-3 py-2 text-sm">
      <span className="min-w-0 flex-1 break-all">{inv.email}</span>
      <span className="text-ink-soft">{ROLE_LABEL[inv.role]}</span>
      <span className="text-xs text-ink-soft">until {formatTime(inv.expiresAt).text}</span>
      <Button
        variant="quiet"
        className="min-h-9"
        busy={actions.revoke.isPending}
        onClick={() => actions.revoke.mutate(inv.id)}
      >
        Cancel<span className="sr-only"> invitation for {inv.email}</span>
      </Button>
    </li>
  );
}
