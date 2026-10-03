import { useState } from "react";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, type Site } from "../lib/api.ts";
import { formatTime } from "../lib/format.ts";
import { useMode } from "../lib/prefs.ts";
import { useSession } from "../lib/session.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { CopyField } from "../ui/CopyField.tsx";
import { Field } from "../ui/Field.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";
import { Term } from "../ui/Term.tsx";
import { VerifyPanel } from "./verify-panel.tsx";

const METHOD_LABEL = { dns: "DNS record", meta: "meta tag", file: "file" } as const;

function RotateSecret({ orgId, siteId }: { orgId: string; siteId: string }) {
  const [confirming, setConfirming] = useState(false);
  const rotate = useMutation({
    mutationFn: () =>
      api<{ secretKey: string }>(`/orgs/${orgId}/sites/${siteId}/rotate-secret`, { body: {} }),
    onSuccess: () => setConfirming(false),
  });
  if (rotate.data) {
    return (
      <div className="flex flex-col gap-3">
        <CopyField label="New secret key (shown once)" value={rotate.data.secretKey} secret />
        <Banner tone="attention" title="Update your connections">
          The old key has stopped working. Paste this one wherever the old one was used.
        </Banner>
      </div>
    );
  }
  if (!confirming) {
    return (
      <Button variant="secondary" className="self-start" onClick={() => setConfirming(true)}>
        Replace secret key
      </Button>
    );
  }
  return (
    <div className="flex flex-col gap-3 rounded-xl bg-attention-wash p-4">
      <p className="text-sm">
        The current key stops working immediately. Do this if the key may have leaked.
      </p>
      <div className="flex gap-2">
        <Button busy={rotate.isPending} onClick={() => rotate.mutate()}>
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

export function SiteDetailPage() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId" });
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
    <div className="animate-rise flex flex-col gap-8">
      <Link
        to="/o/$orgId"
        params={{ orgId }}
        className="self-start text-sm text-ink-soft hover:text-ink"
      >
        ← All websites
      </Link>
      <PageTitle eyebrow="Website" title={s.domain} />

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
          We won't check this website until you prove it's yours.
        </Banner>
      )}

      <div className="grid gap-4 lg:grid-cols-[3fr_2fr]">
        {!s.verifiedAt && canManage ? (
          <Panel>
            <h2 className="mb-4 text-lg font-semibold">Confirm ownership</h2>
            <VerifyPanel orgId={orgId} site={s} onVerified={() => site.refetch()} />
          </Panel>
        ) : (
          <Panel className="flex flex-col gap-3">
            <h2 className="text-lg font-semibold">Next: connect your website</h2>
            <p className="text-ink-soft">
              Connection options (a one-line snippet, a WordPress plugin, a Cloudflare connector and
              server SDKs) arrive in the next release. Your keys below are ready for them.
            </p>
          </Panel>
        )}

        <Panel className="flex flex-col gap-5">
          <h2 className="text-lg font-semibold">Keys</h2>
          <CopyField label="Public key" value={s.publicKey} />
          <p className="-mt-2 text-sm text-ink-soft">
            Safe to put in your website's pages. The{" "}
            <Term explain="Used by server connections to sign data. Only a fingerprint is stored, so if you lose it, replace it.">
              secret key
            </Term>{" "}
            was shown once when you added the site.
          </p>
          {canManage ? <RotateSecret orgId={orgId} siteId={s.id} /> : null}
        </Panel>
      </div>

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
