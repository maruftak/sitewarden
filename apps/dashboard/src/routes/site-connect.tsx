import { useState } from "react";
import { Link, useParams } from "@tanstack/react-router";
import { useSite } from "../lib/site.ts";
import { Banner } from "../ui/Banner.tsx";
import { CopyField } from "../ui/CopyField.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { Panel } from "../ui/Panel.tsx";

type Builder = "builder" | "wordpress" | "cloudflare" | "node" | "other";

const CHOICES: { id: Builder; label: string; hint: string }[] = [
  { id: "builder", label: "Wix, Squarespace, Shopify or Webflow", hint: "A website builder" },
  { id: "wordpress", label: "WordPress", hint: "Hosted anywhere" },
  { id: "cloudflare", label: "My domain's DNS is on Cloudflare", hint: "Any kind of site" },
  { id: "node", label: "Node.js or Next.js", hint: "You or your developer can change the code" },
  { id: "other", label: "Something else, or not sure", hint: "Start with the snippet" },
];

const WHERE_TO_PASTE: Record<Builder, string> = {
  builder:
    "Wix: Settings → Custom code → Add to head. Squarespace: Settings → Advanced → Code injection → Header. Shopify: Online store → Themes → Edit code → theme.liquid, before </head>. Webflow: Site settings → Custom code → Head code.",
  wordpress:
    "Use a header-code plugin (for example WPCode) and paste it into the site-wide header. A dedicated WordPress plugin that also sees logins and attacks is coming.",
  cloudflare: "Paste it before </head> on every page, as well as setting up the connector below.",
  node: 'Add it to your root layout (Next.js: app/layout.tsx with next/script, strategy "afterInteractive").',
  other: "Paste it before </head> on every page of your site.",
};

/** Ingest base URL baked in at build time (empty if not configured). */
const INGEST = __INGEST_URL__.replace(/\/v1\/collect$/, "");

function SnippetStep({ publicKey, builder }: { publicKey: string; builder: Builder }) {
  const src = `${window.location.origin}${__SNIPPET_PATH__}`;
  // With the connector in front, beacons go to the site's own domain and are
  // relayed in its batches (ADR 0004 §3).
  const endpoint = builder === "cloudflare" ? ' data-endpoint="/_sitewarden/collect"' : "";
  const tag = `<script async src="${src}" integrity="${__SNIPPET_SRI__}" crossorigin="anonymous" data-site="${publicKey}"${endpoint}></script>`;
  return (
    <section className="flex flex-col gap-3" aria-labelledby="snippet-heading">
      <h3 id="snippet-heading" className="font-semibold">
        Add the visitor snippet
      </h3>
      <p className="text-sm text-ink-soft">{WHERE_TO_PASTE[builder]}</p>
      <CopyField label="Snippet" value={tag} />
      <p className="text-xs text-ink-soft">
        Under 1 KB, loads in the background, sets no cookies and can't break your page if we're
        down.
      </p>
    </section>
  );
}

function EdgeStep({ publicKey }: { publicKey: string }) {
  return (
    <section className="flex flex-col gap-3" aria-labelledby="edge-heading">
      <h3 id="edge-heading" className="font-semibold">
        Add the Cloudflare connector (recommended)
      </h3>
      <p className="text-sm text-ink-soft">
        A small Worker on your own free Cloudflare account that sits in front of your site. It sees
        every request, including attacks that never run JavaScript, and adds no noticeable delay. If
        our service is down, your site keeps working.
      </p>
      <ol className="ml-5 list-decimal space-y-1 text-sm">
        <li>In Cloudflare, create a Worker from the connector template.</li>
        <li>Add these settings to it (the secret as an encrypted secret):</li>
      </ol>
      <CopyField label="SITE_KEY" value={publicKey} />
      <CopyField label="INGEST_URL" value={INGEST || "https://in.<your domain>"} />
      <p className="text-sm text-ink-soft">
        SECRET_KEY is the secret key shown once when you added this site. Lost it? Replace it in
        Settings.
      </p>
      <ol start={3} className="ml-5 list-decimal space-y-1 text-sm">
        <li>Add a route for your domain (for example example.com/*) and choose “Fail open”.</li>
      </ol>
    </section>
  );
}

function NodeStep({ publicKey }: { publicKey: string }) {
  const code = [
    'import { createMonitor } from "@soc/sdk-node";',
    "",
    "const monitor = createMonitor({",
    `  siteKey: "${publicKey}",`,
    "  secretKey: process.env.SITE_SECRET_KEY,",
    `  endpoint: "${INGEST || "https://in.<your domain>"}",`,
    "});",
    "",
    "app.use(monitor.express()); // or fastify.register(monitor.fastify())",
    "",
    "// After your own login check:",
    'monitor.auth({ type: "login.failure", identifier: email, reason: "bad_password", req });',
  ].join("\n");
  return (
    <section className="flex flex-col gap-3" aria-labelledby="node-heading">
      <h3 id="node-heading" className="font-semibold">
        Add the Node.js SDK
      </h3>
      <p className="text-sm text-ink-soft">
        Sees every request your server handles and every login, with the outcome. Usernames and
        emails are fingerprinted on your server; we never receive them.
      </p>
      <CopyField label="Server code" value={code} />
    </section>
  );
}

const COVERAGE = [
  ["Snippet", "Yes", "Some", "No", "No"],
  ["Cloudflare connector", "Yes", "Yes", "Yes", "By login page"],
  ["Node.js SDK", "Yes", "Yes", "Yes", "Yes, with outcome"],
] as const;

export function SiteConnectPage() {
  const { orgId, siteId } = useParams({ from: "/o/$orgId/sites/$siteId/connect" });
  const site = useSite(orgId, siteId);
  const [builder, setBuilder] = useState<Builder | null>(null);
  if (site.isPending) return <Loading />;
  if (site.isError) return <ApiErrorView error={site.error} />;
  const s = site.data;

  if (!s.verifiedAt) {
    return (
      <Banner tone="attention" title="Confirm you own this website first">
        <Link to="/o/$orgId/sites/$siteId" params={{ orgId, siteId }} className="underline">
          Go to the ownership check
        </Link>
      </Banner>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      {!__INGEST_URL__ ? (
        <Banner tone="alert" title="This dashboard was built without an ingest address">
          Set VITE_INGEST_URL when building, or the snippet won't know where to send data.
        </Banner>
      ) : null}
      <Panel>
        <fieldset className="flex flex-col gap-3">
          <legend className="mb-3 text-lg font-semibold">What is your website built with?</legend>
          <div className="grid gap-2 sm:grid-cols-2">
            {CHOICES.map((c) => (
              <label
                key={c.id}
                className="flex cursor-pointer items-start gap-3 rounded-xl p-3 ring-1 ring-rule hover:ring-ink-faint has-checked:ring-2 has-checked:ring-ink"
              >
                <input
                  type="radio"
                  name="builder"
                  className="mt-1 size-4 accent-ink"
                  checked={builder === c.id}
                  onChange={() => setBuilder(c.id)}
                />
                <span className="flex flex-col">
                  <span className="font-medium">{c.label}</span>
                  <span className="text-sm text-ink-soft">{c.hint}</span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>
      </Panel>

      {builder ? (
        <Panel className="flex flex-col gap-8">
          {builder === "cloudflare" ? <EdgeStep publicKey={s.publicKey} /> : null}
          {builder === "node" ? <NodeStep publicKey={s.publicKey} /> : null}
          <SnippetStep publicKey={s.publicKey} builder={builder} />
          <p className="text-sm text-ink-soft">
            When it's in place, the{" "}
            <Link to="/o/$orgId/sites/$siteId" params={{ orgId, siteId }} className="underline">
              Overview
            </Link>{" "}
            turns green within a minute.
          </p>
        </Panel>
      ) : null}

      <Panel>
        <h3 className="mb-3 font-semibold">What each connection can see</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-ink-soft">
              <tr className="border-b border-rule">
                <th scope="col" className="py-2 pr-4 font-medium">
                  Connection
                </th>
                <th scope="col" className="py-2 pr-4 font-medium">
                  Visitors
                </th>
                <th scope="col" className="py-2 pr-4 font-medium">
                  Bots
                </th>
                <th scope="col" className="py-2 pr-4 font-medium">
                  Attacks
                </th>
                <th scope="col" className="py-2 font-medium">
                  Logins
                </th>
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
          Attack tools don't run JavaScript, so the snippet alone can't see attacks. Use the
          connector or the SDK for that.
        </p>
      </Panel>
    </div>
  );
}
