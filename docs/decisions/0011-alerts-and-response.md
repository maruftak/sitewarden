# 0011 — Alerts, response and the team

- Status: accepted (2026-10-04). Milestone M4.

## Decisions

1. **Channel settings are sealed per row.** AES-256-GCM with a key derived by HKDF from the `ENCRYPTION_KEY` Worker secret (salt `soc-notify`, info `channel-config:v1`). The authenticated data is `channel:<org id>:<channel id>`, so a ciphertext copied into another row or org doesn't open. The API and ingest Workers hold the same secret; values carry a `v1.` prefix for rotation.
2. **A channel proves itself before it gets alerts.** Adding one sends a 6-digit code to it (stored as a SHA-256 bound to the channel id, 30 minutes, 5 tries per 15 minutes). Unverified or disabled channels are skipped by the routing policy. This stops the product being used to send mail or webhooks to strangers; creation is also capped (10 channels per workspace, 20 new per workspace and per person a day).
3. **Text only, everywhere.** Email is plain text, Telegram has no parse mode, Slack and Discord bodies are escaped and Discord mentions are off. Titles and summaries come from rule templates, never raw payloads. Webhooks are JSON signed as `X-SiteWarden-Signature: t=<ms>,v1=hex(HMAC-SHA256(secret, "<t>.<body>"))`; the secret is shown once.
4. **Every outbound request goes through the SSRF guard** (`safeFetch`): public HTTPS hosts only, no redirects for POSTs, 8 s timeout, 4 KB response cap. Delivery failures reach the caller without detail, so channel creation can't be used to probe what the fetcher can reach.
5. **Routing:** each channel has a minimum severity for instant alerts; medium goes to the daily digest (queued rows, sent by the M5 jobs Worker); quiet hours in the channel's time zone hold everything but critical; at most 20 alerts per channel per hour, and the 20th says the rest are held back. One alert per incident plus one escalation. High and critical incidents flush the site monitor at once instead of waiting for the minute flush, which keeps alerts inside 60 seconds.
6. **Auto-block is opt-in per rule** (`autoBlockHours`, 0 by default, at most 720). Only a single IP is blocked, never a verified search engine, an allowlisted source or an address the org's own members used the dashboard from in the last 30 days, and the block is audited as `system`. Every block shows Undo on its incident while it lasts. The edge connector pulls the signed `/v1/blocklist` (cached 30 s) and fails open.
7. **AI notes are a convenience, not a source of truth.** Workers AI (`llama-3.1-8b-instruct`, at most 20 per site a day, medium and above). Incident data goes in a delimited JSON block with angle brackets removed; the output is stripped of links and markdown, capped at 700 characters, and labelled as AI-written. No binding locally, so nothing runs in tests or local dev.
8. **Team:** everyone sees the team; owners change roles; owners remove anyone, admins remove analysts and viewers, anyone can leave. A workspace never loses its last owner: the check runs before the change and again after it, and a change that leaves no owner is undone. Invitations are 256-bit tokens mailed once and stored as SHA-256 for 7 days; only owners invite owners and admins; accepting needs the invited address on a verified account.
9. **IOC export** per incident as CSV or JSON. CSV cells starting with `= + - @`, tab or CR get a leading apostrophe so spreadsheets show them as text.
10. **Sign-ins from a browser and system not used for 90 days are emailed** ("Chrome on macOS"; no IP database). The first sign-in has nothing to compare against.
11. **D1 writes that never ran are retried; flushes that fail are finished later.** The data layer retries statements and batches that failed with lock contention or D1 "overloaded" errors (never errors that may follow a commit). A site monitor whose flush fails keeps its unsaved events and incidents and tries again from an alarm (2 s, doubling to a minute); inserts that might repeat skip existing keys, and reputation sightings, alerts and alert state are tracked so nothing is counted or sent twice. Found by a lost incident in E2E, where two local Workers share one SQLite file.

## Deviations

- The daily digest, weekly report and budget email are sent by the jobs Worker in M5; M4 queues the rows.
- Telegram needs the operator's own bot token (`TELEGRAM_BOT_TOKEN`); without it the option is hidden.
- Workers AI is bound only in the deployed environments.
