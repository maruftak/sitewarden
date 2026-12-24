# 0015 — Connectors: one code, one format, proof without DNS

- Status: accepted (2026-12-24).
- Context: a site owner has to connect their site in a few minutes without
  touching DNS or reading documentation, and the same events have to arrive the
  same way whether they come from WordPress (PHP), a Cloudflare Worker, a Node
  app (TypeScript), or a server's access log (Python). These are the decisions
  that make that work, and the regression tests live with each connector plus
  the shared vectors in `packages/shared/test/vectors/`.

## Decisions

1. **One connection code carries everything.** A code is
   `sw1.<base64url of {e: endpoint, k: public key, s: secret key, v: token}>.<CRC-32>`
   (`packages/shared/src/connection-code.ts`). The owner copies one string from
   the Connect page into one setting; the connector reads the ingest endpoint
   and its keys from it. The CRC guards against a truncated paste, not tampering
   — the code is a secret because it holds the secret key, so it never appears
   in client code or logs.

2. **The connector proves ownership itself, so nobody edits DNS.** Each
   connector answers the site's ownership challenge at
   `/.well-known/sitewarden-verify.txt` (`VERIFY_PATH`) with the token from the
   code. When the owner presses "Check now", the API fetches that path; a file,
   a meta tag or a DNS TXT record are all still accepted, but the connector path
   is the one that needs no extra step.

3. **One signed event format for every connector.** Events are posted to
   `POST {endpoint}/v1/events` and signed `X-Signature =
hex(HMAC-SHA256(hex(SHA-256(secret)), "<timestamp>.<body>"))`, with
   `X-Site-Key`, `X-Timestamp` and `X-Source`. The signing, client-IP, redaction,
   connection-code and folding rules are pinned by shared JSON vectors that the
   TypeScript, PHP and Python code are all tested against, so a change that would
   make one connector disagree fails a test.

4. **Watching is the default; blocking is enforced only where the connector can
   answer a request inline.** The Cloudflare Worker, the WordPress plugin, and
   (opt-in) the Node package can turn a blocked address away with a 403, because
   they sit in the request path; they fetch the signed block list and fail open.
   The server-log agent reads logs after the fact, so it only observes — turning
   its findings into firewall rules is left to the owner's own system.

5. **Enrichment the connector can't do happens server-side.** A connector that
   can't tell where a visitor is (the WordPress plugin, the agent, Node off
   Cloudflare) sends no country; ingest fills in country and ASN for login
   events from Team Cymru over DoH, cached and budgeted, so the geo login rules
   work the same everywhere. A country the connector does send always wins.
