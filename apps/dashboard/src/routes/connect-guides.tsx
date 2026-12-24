import { useState, type ReactNode } from "react";
import { INGEST_ORIGIN, REPO } from "../lib/connect.ts";
import { formatBytes } from "../lib/format.ts";
import type { Site } from "../lib/api.ts";
import { CopyField } from "../ui/CopyField.tsx";
import { Segmented } from "../ui/Segmented.tsx";
import { Step } from "../ui/Steps.tsx";

/** How to install each connection. Every guide ends where the page's own check begins. */

const link = "font-medium text-ink underline underline-offset-4";
const button =
  "inline-flex min-h-11 items-center self-start rounded-lg bg-ink px-4 font-medium text-paper shadow-raised hover:bg-ink/90";
const mono = "font-mono text-[0.95em] text-ink";

type Download = (typeof __CONNECTORS__)[keyof typeof __CONNECTORS__];

function DownloadLink({ item, children }: { item: Download; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1.5">
      <a href={`/connectors/${item.file}`} download className={button}>
        {children}
      </a>
      <details className="text-xs">
        <summary className="cursor-pointer">
          Version {item.version}, {formatBytes(item.bytes)}
        </summary>
        <p className="mt-1 break-all">
          SHA-256 <code className="font-mono">{item.sha256}</code>
        </p>
      </details>
    </div>
  );
}

export function WordPressGuide({ code }: { code: ReactNode }) {
  return (
    <>
      <Step title="Install the plugin">
        <p>
          Download it, then in WordPress go to Plugins → Add New → Upload Plugin, choose the file
          and activate it.
        </p>
        <DownloadLink item={__CONNECTORS__.wordpress}>Download the plugin</DownloadLink>
        <p>
          On WordPress.com, plugins need a plan that allows uploading them. Without one, choose
          “Something else” above.
        </p>
      </Step>
      <Step title="Paste your connection code">
        <p>In WordPress, open Settings → SiteWarden, paste the code and press Connect.</p>
        {code}
      </Step>
    </>
  );
}

export function CloudflareGuide({ site, code }: { site: Site; code: ReactNode }) {
  const deploy = `https://deploy.workers.cloudflare.com/?url=${REPO}/tree/main/connectors/cloudflare`;
  return (
    <>
      <Step title="Put the connector on your Cloudflare account">
        <p>
          It's a small Worker that runs on your own free Cloudflare account. When Cloudflare asks
          for <span className={mono}>SITEWARDEN_CODE</span>, paste this:
        </p>
        {code}
        <a href={deploy} target="_blank" rel="noreferrer" className={button}>
          Deploy to Cloudflare
        </a>
        <details>
          <summary className="cursor-pointer">Set it up by hand instead</summary>
          <ol className="mt-2 ml-5 list-decimal space-y-1">
            <li>In Cloudflare, go to Workers & Pages and create a Worker.</li>
            <li>
              Choose Edit code, replace everything with{" "}
              <a href={`/connectors/${__CONNECTORS__.worker.file}`} download className={link}>
                this file
              </a>{" "}
              and deploy it.
            </li>
            <li>
              Under Settings → Variables and Secrets, add the secret{" "}
              <span className={mono}>SITEWARDEN_CODE</span> with your connection code.
            </li>
          </ol>
        </details>
      </Step>
      <Step title="Put it in front of your website">
        <p>
          Open the Worker in Cloudflare, then Settings → Domains & Routes → Add → Route. Choose your
          domain, and use this route:
        </p>
        <CopyField label="Route" value={`*${site.domainAscii}/*`} />
        <p>
          Set the failure mode to <strong className="text-ink">Fail open</strong>. If you ever pass
          Cloudflare's free limit of 100,000 requests a day, visitors then simply go straight to
          your website.
        </p>
      </Step>
    </>
  );
}

const NODE_SAMPLES = {
  express: `import { createMonitor } from "sitewarden";

const monitor = createMonitor({ code: process.env.SITEWARDEN_CODE });
app.use(monitor.express()); // before your routes`,
  fastify: `import { createMonitor } from "sitewarden";

const monitor = createMonitor({ code: process.env.SITEWARDEN_CODE });
monitor.fastify()(app, {}, () => {});`,
  next: `// proxy.ts (middleware.ts before Next.js 16)
import { NextResponse, type NextFetchEvent, type NextRequest } from "next/server";
import { createMonitor } from "sitewarden";

const monitor = createMonitor({ code: process.env.SITEWARDEN_CODE });

export function proxy(request: NextRequest, event: NextFetchEvent) {
  return monitor.next(request, event) ?? NextResponse.next();
}

export const config = { matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"] };`,
};

export function NodeGuide({ code }: { code: ReactNode }) {
  const [kind, setKind] = useState<keyof typeof NODE_SAMPLES>("express");
  return (
    <>
      <Step title="Add the package">
        <p>Put this file in your project's folder and install it from there.</p>
        <DownloadLink item={__CONNECTORS__.node}>Download the package</DownloadLink>
        <CopyField label="In your project" value={`npm install ./${__CONNECTORS__.node.file}`} />
      </Step>
      <Step title="Give your server the connection code">
        <p>
          Set it as the environment variable <span className={mono}>SITEWARDEN_CODE</span>, the same
          way you set your other secrets. Don't commit it.
        </p>
        {code}
      </Step>
      <Step title="Add it to your app">
        <Segmented
          label="Framework"
          value={kind}
          onChange={setKind}
          options={[
            { id: "express", label: "Express" },
            { id: "fastify", label: "Fastify" },
            { id: "next", label: "Next.js" },
          ]}
        />
        <CopyField label="Code" value={NODE_SAMPLES[kind]} />
        <p>To see password guessing too, call this after your own login check:</p>
        <CopyField
          label="After a login"
          value={`monitor.auth({ type: ok ? "login.success" : "login.failure", identifier: email, req });`}
        />
        <p>Emails and usernames are scrambled on your server. We never receive them.</p>
      </Step>
    </>
  );
}

export function ServerGuide({ site, code }: { site: Site; code: ReactNode }) {
  const { file } = __CONNECTORS__.agent;
  return (
    <>
      <Step title="Get the agent onto your server">
        <p>
          It's one file that reads your web server's access log: Nginx, Apache or Caddy, on any
          Linux server with Python 3. Log in to the server and run:
        </p>
        <CopyField
          label="On your server"
          value={`curl -fsSLO ${window.location.origin}/connectors/${file}`}
        />
        <DownloadLink item={__CONNECTORS__.agent}>Or download it here</DownloadLink>
      </Step>
      <Step title="Install it">
        <CopyField
          label="Install"
          value={`sudo python3 ${file} install --domain ${site.domainAscii}`}
        />
        <p>It finds your logs, asks which one is this website's, and asks for this code:</p>
        {code}
        <p>
          It can also put a small file among your website's files, which proves that the website is
          yours. After that it runs by itself, may only read, and starts with the server.
        </p>
      </Step>
    </>
  );
}

const BUILDERS =
  "Wix: Settings → Custom code → Add to head. Squarespace: Settings → Advanced → Code injection → Header. Shopify: Online store → Themes → Edit code → theme.liquid, before </head>. Webflow: Site settings → Custom code → Head code.";

/** The visitor snippet. The ownership tag travels with it, so there is one thing to paste. */
export function SnippetGuide({ site, builder }: { site: Site; builder: boolean }) {
  const tag = `<script async src="${window.location.origin}${__SNIPPET_PATH__}" integrity="${__SNIPPET_SRI__}" crossorigin="anonymous" data-site="${site.publicKey}"></script>`;
  return (
    <Step title="Paste this into your website's head">
      <p>
        {builder
          ? BUILDERS
          : "Put it before </head> on every page. Most systems have a setting called “custom code”, “header code” or “code injection”."}
      </p>
      <CopyField label="Snippet" value={`${site.verification.metaTag}\n${tag}`} />
      <p>
        The first line proves the website is yours. The second counts visits: it's under 1 KB, sets
        no cookies, and can't break your page if we're down.
      </p>
    </Step>
  );
}

export const hasIngest = INGEST_ORIGIN !== "";
