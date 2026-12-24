import { useState, type ReactNode } from "react";
import { useParams } from "@tanstack/react-router";
import type { Site } from "../lib/api.ts";
import { ApiError } from "../lib/api.ts";
import {
  codeFor,
  CONNECTION_NAMES,
  useCheckOwnership,
  useNewSecret,
  useSecret,
  usesSecret,
} from "../lib/connect.ts";
import { timeAgo } from "../lib/format.ts";
import { useCanManage, useSite } from "../lib/site.ts";
import { useTrafficStatus } from "../lib/traffic.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { CopyField } from "../ui/CopyField.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { Panel } from "../ui/Panel.tsx";
import { Step, Steps } from "../ui/Steps.tsx";
import {
  CloudflareGuide,
  hasIngest,
  NodeGuide,
  ServerGuide,
  SnippetGuide,
  WordPressGuide,
} from "./connect-guides.tsx";
import { OtherProof } from "./verify-panel.tsx";

type Platform = "wordpress" | "cloudflare" | "builder" | "node" | "server" | "other";

/** The connection each guide sets up, as GET …/traffic/status calls it. */
const SOURCE_OF: Record<Platform, string> = {
  wordpress: "wordpress",
  cloudflare: "edge",
  node: "sdk",
  server: "logs",
  builder: "snippet",
  other: "snippet",
};

const PLATFORMS: { id: Platform; label: string; hint: string }[] = [
  { id: "wordpress", label: "WordPress", hint: "One plugin. Sees attacks and logins too" },
  {
    id: "cloudflare",
    label: "Its domain is on Cloudflare",
    hint: "Any kind of website. Sees attacks too",
  },
  {
    id: "builder",
    label: "Wix, Squarespace, Shopify or Webflow",
    hint: "Website builders",
  },
  { id: "node", label: "Node.js or Next.js", hint: "You or your developer can change the code" },
  { id: "server", label: "My own server", hint: "You can log in to it. Nginx, Apache or Caddy" },
  { id: "other", label: "Something else, or not sure", hint: "Start with the snippet" },
];

/** The connection code, or a way to make one: we can't show an old one again. */
function ConnectionCode({ orgId, site, inUse }: { orgId: string; site: Site; inUse: boolean }) {
  const secret = useSecret(site.id);
  const make = useNewSecret(orgId, site.id);
  const canManage = useCanManage(orgId);
  const [asked, setAsked] = useState(false);
  if (secret)
    return (
      <div className="flex flex-col gap-1.5">
        <CopyField label="Connection code" value={codeFor(site, secret)} secret masked />
        <p className="text-xs">
          Keep it private: it holds this website's secret key. Copy it now, because we can't show it
          again once you leave.
        </p>
      </div>
    );
  if (!canManage)
    return <p>Ask an owner or admin of this workspace for this website's connection code.</p>;
  if (inUse && !asked)
    return (
      <Button variant="secondary" className="self-start" onClick={() => setAsked(true)}>
        Get a new connection code
      </Button>
    );
  return (
    <div className="flex flex-col gap-3">
      {inUse ? (
        <Banner tone="attention" title="The current code stops working at once">
          Connections that use it need the new one. Until then they can't report anything.
        </Banner>
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button busy={make.isPending} onClick={() => make.mutate()}>
          {inUse ? "Replace it" : "Show my connection code"}
        </Button>
        {inUse ? (
          <Button variant="quiet" onClick={() => setAsked(false)}>
            Cancel
          </Button>
        ) : null}
      </div>
      {make.error ? (
        <Banner
          tone="alert"
          title={make.error instanceof ApiError ? make.error.message : "That didn't work"}
        />
      ) : null}
    </div>
  );
}

/** The last step: prove it's yours, then wait for the first report. */
function Finish({ orgId, site, platform }: { orgId: string; site: Site; platform: Platform }) {
  const check = useCheckOwnership(orgId, site.id);
  const source = SOURCE_OF[platform];
  const status = useTrafficStatus(orgId, site.id, {
    enabled: site.verifiedAt !== null,
    waitFor: source,
  });
  const canManage = useCanManage(orgId);
  const seen = status.data?.sources.find((s) => s.source === source);
  if (site.verifiedAt && seen)
    return (
      <Banner tone="ok" title="Connected">
        {CONNECTION_NAMES[source]}: last heard from {timeAgo(seen.ts)}.
      </Banner>
    );
  if (site.verifiedAt)
    return (
      <>
        <Banner tone="ok" title="Ownership confirmed">
          Now visit your website once. The first report arrives within a minute.
        </Banner>
        {platform === "cloudflare" ? (
          <p>
            Nothing after a few minutes?{" "}
            <a
              href={`https://${site.domainAscii}/_sitewarden/status?key=${site.publicKey}`}
              target="_blank"
              rel="noreferrer"
              className="font-medium text-ink underline underline-offset-4"
            >
              Ask the connector what's wrong
            </a>
            .
          </p>
        ) : null}
      </>
    );
  if (!canManage) return <p>Ask an owner or admin of this workspace to finish this step.</p>;
  const result = check.data;
  return (
    <>
      <p>
        We look at <span className="font-mono text-ink">{site.domain}</span> to confirm that it's
        yours. Nothing is recorded until then.
      </p>
      <Button className="self-start" busy={check.isPending} onClick={() => check.mutate()}>
        Check now
      </Button>
      {result && !result.verified ? (
        <Banner tone="attention" title="Not there yet">
          {result.reason}
        </Banner>
      ) : null}
      {check.error ? (
        <Banner
          tone="alert"
          title={check.error instanceof ApiError ? check.error.message : "The check failed"}
        />
      ) : null}
      <OtherProof site={site} />
    </>
  );
}

function Guide({
  orgId,
  site,
  platform,
  inUse,
}: {
  orgId: string;
  site: Site;
  platform: Platform;
  inUse: boolean;
}) {
  const code = <ConnectionCode orgId={orgId} site={site} inUse={inUse} />;
  const guides: Record<Platform, ReactNode> = {
    wordpress: <WordPressGuide code={code} />,
    cloudflare: <CloudflareGuide site={site} code={code} />,
    node: <NodeGuide code={code} />,
    server: <ServerGuide site={site} code={code} />,
    builder: <SnippetGuide site={site} builder />,
    other: <SnippetGuide site={site} builder={false} />,
  };
  return (
    <Panel>
      <Steps>
        {guides[platform]}
        <Step title="Check that it works">
          <Finish orgId={orgId} site={site} platform={platform} />
        </Step>
      </Steps>
    </Panel>
  );
}

/** What is already reporting, so nobody sets up the same thing twice. */
function Reporting({ sources }: { sources: { source: string; ts: number }[] }) {
  if (sources.length === 0) return null;
  return (
    <Panel>
      <h2 className="mb-3 text-lg font-semibold">Reporting now</h2>
      <ul className="flex flex-col divide-y divide-rule">
        {[...sources]
          .sort((a, b) => b.ts - a.ts)
          .map((s) => (
            <li key={s.source} className="flex justify-between gap-4 py-2 first:pt-0 last:pb-0">
              <span className="font-medium">{CONNECTION_NAMES[s.source] ?? s.source}</span>
              <span className="text-sm text-ink-soft">last heard from {timeAgo(s.ts)}</span>
            </li>
          ))}
      </ul>
    </Panel>
  );
}

const COVERAGE = [
  ["WordPress plugin", "Yes", "Yes", "Yes", "Yes"],
  ["Cloudflare connector", "Yes", "Yes", "Yes", "On your login page"],
  ["Node.js package", "Yes", "Yes", "Yes", "Yes, once you add one line"],
  ["Server agent", "Yes", "Yes", "Yes", "On your login page"],
  ["Snippet", "Yes", "Some", "No", "No"],
] as const;

function Coverage() {
  return (
    <Panel>
      <h2 className="mb-3 text-lg font-semibold">What each connection can see</h2>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="text-ink-soft">
            <tr className="border-b border-rule">
              {["Connection", "Visitors", "Bots", "Attacks", "Logins"].map((h) => (
                <th key={h} scope="col" className="py-2 pr-4 font-medium">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {COVERAGE.map(([name, ...cells]) => (
              <tr key={name} className="border-b border-rule/60 last:border-0">
                <th scope="row" className="py-2 pr-4 font-medium">
                  {name}
                </th>
                {cells.map((v, i) => (
                  <td key={i} className="py-2 pr-4">
                    {v}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-3 text-sm text-ink-soft">
        Attack tools don't run JavaScript, so the snippet alone can't see attacks.
      </p>
    </Panel>
  );
}

export function SiteConnectPage() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId/connect" });
  return <Connect key={siteId} orgId={orgId} siteId={siteId} />;
}

function Connect({ orgId, siteId }: { orgId: string; siteId: string }) {
  const site = useSite(orgId, siteId);
  const status = useTrafficStatus(orgId, siteId, { enabled: Boolean(site.data?.verifiedAt) });
  const [platform, setPlatform] = useState<Platform | null>(null);

  if (site.isPending) return <Loading />;
  if (site.isError) return <ApiErrorView error={site.error} />;
  const sources = status.data?.sources ?? [];

  return (
    <div className="flex flex-col gap-6">
      {!hasIngest ? (
        <Banner tone="alert" title="This dashboard was built without an ingest address">
          Set VITE_INGEST_URL when building, or connections won't know where to send reports.
        </Banner>
      ) : null}
      <Reporting sources={sources} />
      <Panel>
        <fieldset>
          <legend className="mb-3 text-lg font-semibold">What is your website built with?</legend>
          <div className="grid gap-2 sm:grid-cols-2">
            {PLATFORMS.map((p) => (
              <label
                key={p.id}
                className="flex cursor-pointer items-start gap-3 rounded-xl p-3 ring-1 ring-rule hover:ring-ink-faint has-checked:ring-2 has-checked:ring-ink has-focus-visible:outline-2 has-focus-visible:outline-focus"
              >
                <input
                  type="radio"
                  name="platform"
                  className="mt-1 size-4 accent-ink"
                  checked={platform === p.id}
                  onChange={() => setPlatform(p.id)}
                />
                <span className="flex flex-col">
                  <span className="font-medium">{p.label}</span>
                  <span className="text-sm text-ink-soft">{p.hint}</span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>
      </Panel>
      {platform ? (
        <Guide
          orgId={orgId}
          site={site.data}
          platform={platform}
          inUse={sources.some((s) => usesSecret(s.source))}
        />
      ) : null}
      <Coverage />
    </div>
  );
}
