# SiteWarden for Node.js

Tells your SiteWarden account about visits, attacks and logins on your website.
It has no dependencies, adds no noticeable delay, and never throws into your app:
if SiteWarden can't be reached, your site carries on as normal.

```sh
npm install https://<your SiteWarden dashboard>/connectors/sitewarden-node.tgz
```

Copy the connection code from your site's Connect page and keep it on the server,
in an environment variable called `SITEWARDEN_CODE`.

## Express

```js
import express from "express";
import { createMonitor } from "sitewarden";

const app = express();
const monitor = createMonitor({ code: process.env.SITEWARDEN_CODE });
app.use(monitor.express()); // before your routes
```

## Fastify

```js
monitor.fastify()(app, {}, () => {});
```

## Next.js

`proxy.ts` (called `middleware.ts` before Next.js 16):

```ts
import { NextResponse, type NextFetchEvent, type NextRequest } from "next/server";
import { createMonitor } from "sitewarden";

const monitor = createMonitor({ code: process.env.SITEWARDEN_CODE });

export function proxy(request: NextRequest, event: NextFetchEvent) {
  return monitor.next(request, event) ?? NextResponse.next();
}

export const config = { matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"] };
```

This runs before the page does, so SiteWarden sees what was asked for but not
whether it worked.

## Logins

Call this after your own check. It is what makes password guessing visible.

```js
monitor.auth({ type: "login.failure", identifier: email, reason: "bad_password", req });
monitor.auth({ type: "login.success", identifier: email, req });
```

Also `logout`, `password_reset` and `mfa.failure`, and for other changes:

```js
monitor.event("account.role_changed", { identifier: email, reason: "admin", req });
```

## Blocking (optional)

By default the connector only watches. To also turn away addresses on your
site's block list (set from your SiteWarden dashboard) with a 403:

```js
const monitor = createMonitor({ code: process.env.SITEWARDEN_CODE, block: true });
app.use(monitor.express()); // the same line; it now blocks too
```

The list is fetched in the background and refreshed about once a minute, allow
entries always win, and it fails open: if the list can't be fetched, nobody is
blocked. For this to block the right address, make sure the connector sees the
real client IP (see "Behind a proxy" below).

## Confirming that the website is yours

The adapters answer SiteWarden's ownership check by themselves. Press
"Check now" in SiteWarden once your site is running with the code.

## What is sent

Time, IP address, page address, method, response code, duration and browser name.
Passwords, tokens, email addresses and card numbers in addresses are removed first.
Usernames and emails passed to `auth()` are hashed on your server with your own key.
Bodies and cookies are never read.

## Behind a proxy

Forwarding headers can be forged, so they count only when the connection comes
from Cloudflare or your own network. Express's and Fastify's "trust proxy"
settings are respected. For anything else, pass `clientIp`:

```js
createMonitor({ code, clientIp: (req) => req.headers["x-my-cdn-ip"] });
```
