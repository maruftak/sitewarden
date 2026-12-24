import { useState } from "react";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, type Site } from "../lib/api.ts";
import { codeFor, useNewSecret } from "../lib/connect.ts";
import { formatTime } from "../lib/format.ts";
import { useMode } from "../lib/prefs.ts";
import { useSession } from "../lib/session.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { CopyField } from "../ui/CopyField.tsx";
import { Field } from "../ui/Field.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { Panel } from "../ui/Panel.tsx";
import { Term } from "../ui/Term.tsx";

const METHOD_LABEL = { dns: "DNS record", meta: "meta tag", file: "file" } as const;

function RotateSecret({ orgId, site, expert }: { orgId: string; site: Site; expert: boolean }) {
  const [confirming, setConfirming] = useState(false);
  const rotate = useNewSecret(orgId, site.id);
  if (rotate.data) {
    const { secretKey } = rotate.data;
    return (
      <div className="flex flex-col gap-3">
        <CopyField
          label="New connection code (shown once)"
          value={codeFor(site, secretKey)}
          secret
          masked
        />
        {expert ? (
          <CopyField label="The secret key inside it" value={secretKey} secret masked />
        ) : null}
        <Banner tone="attention" title="Update your connections">
          The old code has stopped working. Paste this one wherever the old one was used.
        </Banner>
      </div>
    );
  }
  if (!confirming) {
    return (
      <Button variant="secondary" className="self-start" onClick={() => setConfirming(true)}>
        Get a new connection code
      </Button>
    );
  }
  return (
    <div className="flex flex-col gap-3 rounded-xl bg-attention-wash p-4">
      <p className="text-sm">
        The current code stops working immediately. Do this if it may have leaked.
      </p>
      <div className="flex gap-2">
        <Button
          busy={rotate.isPending}
          onClick={() => rotate.mutate(undefined, { onSuccess: () => setConfirming(false) })}
        >
          Replace it now
        </Button>
        <Button variant="quiet" onClick={() => setConfirming(false)}>
          Cancel
        </Button>
      </div>
    </div>
  );
}

function DeleteSite({ orgId, site }: { orgId: string; site: Site }) {
  const [typed, setTyped] = useState("");
  const navigate = useNavigate();
  const qc = useQueryClient();
  const remove = useMutation({
    mutationFn: () => api<null>(`/orgs/${orgId}/sites/${site.id}`, { method: "DELETE" }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["sites", orgId] });
      await navigate({ to: "/o/$orgId", params: { orgId } });
    },
  });
  return (
    <div className="flex flex-col gap-3">
      <p className="text-sm text-ink-soft">
        Removes the site and all of its stored security data. This cannot be undone.
      </p>
      <Field
        label={`Type ${site.domain} to confirm`}
        mono
        value={typed}
        onChange={(e) => setTyped(e.target.value)}
      />
      <Button
        variant="danger"
        className="self-start"
        disabled={typed.trim() !== site.domain}
        busy={remove.isPending}
        onClick={() => remove.mutate()}
      >
        Remove website
      </Button>
      {remove.error ? (
        <Banner
          tone="alert"
          title={remove.error instanceof ApiError ? remove.error.message : "Failed"}
        />
      ) : null}
    </div>
  );
}

export function SiteSettingsPage() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId/settings" });
  const session = useSession();
  const [mode] = useMode();
  const site = useQuery({
    queryKey: ["sites", orgId, siteId],
    queryFn: () => api<{ site: Site }>(`/orgs/${orgId}/sites/${siteId}`).then((r) => r.site),
  });
  const role = session.data?.memberships.find((m) => m.orgId === orgId)?.role;
  const canManage = role === "owner" || role === "admin";

  if (site.isPending) return <Loading />;
  if (site.isError) return <ApiErrorView error={site.error} />;
  const s = site.data;
  const verified = s.verifiedAt ? formatTime(s.verifiedAt, s.timezone) : null;

  return (
    <div className="flex flex-col gap-6">
      {verified ? (
        <Banner tone="ok" title="Ownership confirmed">
          Verified by {METHOD_LABEL[s.verifyMethod ?? "dns"]}{" "}
          <time dateTime={new Date(s.verifiedAt ?? 0).toISOString()} title={verified.utc}>
            {verified.text}
          </time>
          . We re-check every week.
        </Banner>
      ) : (
        <Banner tone="attention" title="Ownership not confirmed yet">
          <Link
            to="/o/$orgId/sites/$siteId/connect"
            params={{ orgId, siteId }}
            className="underline"
          >
            Connect this website to confirm it
          </Link>
          .
        </Banner>
      )}

      <Panel className="flex flex-col gap-5">
        <h2 className="text-lg font-semibold">Keys</h2>
        <CopyField label="Public key" value={s.publicKey} />
        <p className="-mt-2 text-sm text-ink-soft">
          Safe to put in your website's pages. Your{" "}
          <Term explain="Everything a plugin or connector needs, including the secret key it signs its reports with. We store only a fingerprint of the key, so we can't show it again.">
            connection code
          </Term>{" "}
          was shown once, when you connected this website.
        </p>
        {canManage ? <RotateSecret orgId={orgId} site={s} expert={mode === "expert"} /> : null}
      </Panel>

      {mode === "expert" ? (
        <Panel>
          <h2 className="mb-3 text-lg font-semibold">Details</h2>
          <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-2 font-mono text-sm">
            <dt className="text-ink-faint">site_id</dt>
            <dd className="break-all">{s.id}</dd>
            <dt className="text-ink-faint">domain_ascii</dt>
            <dd className="break-all">{s.domainAscii}</dd>
            <dt className="text-ink-faint">timezone</dt>
            <dd>{s.timezone}</dd>
            <dt className="text-ink-faint">verify_method</dt>
            <dd>{s.verifyMethod ?? "none"}</dd>
            <dt className="text-ink-faint">created_at</dt>
            <dd>{new Date(s.createdAt).toISOString()}</dd>
          </dl>
        </Panel>
      ) : null}

      {canManage ? (
        <Panel className="ring-alert/30">
          <h2 className="mb-3 text-lg font-semibold">Remove website</h2>
          <DeleteSite orgId={orgId} site={s} />
        </Panel>
      ) : null}
    </div>
  );
}
