# SiteWarden connector for Cloudflare

A small Worker that sits in front of your website, on your own Cloudflare
account. It sees every request, including attacks that never run JavaScript,
and reports them to SiteWarden. It works for any website whose domain uses
Cloudflare, whatever it is built with, and fits in Cloudflare's free plan
(100,000 requests a day).

If the Worker or SiteWarden has a problem, your visitors still get your site.

## Set it up

1. Deploy it:

   [![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/maruftak/sitewarden/tree/main/connectors/cloudflare)

   When asked for `SITEWARDEN_CODE`, paste the connection code from your site's
   Connect page.

2. Put it in front of your site: in Cloudflare open the Worker, then
   Settings → Domains & Routes → Add → Route.
   - Zone: your domain
   - Route: `*example.com/*`, with your domain
   - Failure mode: **Fail open**. If you ever pass the free plan's daily limit,
     visitors then go straight to your site.

3. In SiteWarden, press "Check now". The Worker answers the ownership check, so
   you don't have to add a DNS record.

Or from a terminal, in a copy of this folder:

```sh
npm install
npx wrangler secret put SITEWARDEN_CODE
npx wrangler deploy
```

Prefer not to use either? Create an empty Worker in Cloudflare's dashboard,
paste `worker.js` into the editor, and add `SITEWARDEN_CODE` as a secret under
Settings → Variables and Secrets. It then sends by itself, without the buffer.

## Settings

| Name              | What it does                                                   |
| ----------------- | -------------------------------------------------------------- |
| `SITEWARDEN_CODE` | Secret. The connection code. The only one you need.            |
| `BLOCK_MODE`      | `on` refuses visitors on your site's block list with a 403.    |
| `LOGIN_PATHS`     | Your login pages, separated by commas.                         |
| `FLUSH_MINUTES`   | How often ordinary visits are reported. Attacks go right away. |

## Is it working?

Open `https://example.com/_sitewarden/status?key=<your site key>`. The site key
starts with `pk_live_` and isn't secret.

- `"connection": "ok"`: all good.
- `"no_code"`: the secret `SITEWARDEN_CODE` is missing or incomplete.
- `"unknown_key"`: confirm ownership in SiteWarden first.
- Your own site's "not found" page: the route isn't in place yet.

`worker.js` is built from [packages/edge-connector](../../packages/edge-connector).
