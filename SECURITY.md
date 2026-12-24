# Security Policy

SiteWarden is a security product, so we take vulnerabilities in it seriously
and are grateful to the people who report them responsibly.

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for a security
problem.** Disclosing it in the open puts every user at risk before a fix
exists.

Instead, report it privately through GitHub:

1. Go to the **Security** tab of this repository.
2. Click **Report a vulnerability** (GitHub's private advisory form).
3. Describe the issue, the affected component, and how to reproduce it.

If you can't use GitHub advisories, open a regular issue that says only _"I'd
like to report a security issue privately"_ — with no details — and we'll
arrange a private channel.

Please include, where you can:

- which part is affected (a Worker, the dashboard, a specific connector);
- a minimal way to reproduce it, or a proof of concept;
- the impact as you see it.

## What to expect

- We aim to acknowledge a report within a few days.
- We'll confirm the issue, agree a severity, and keep you updated while we work
  on a fix.
- Once a fix is out, we're glad to credit you in the advisory — tell us how
  you'd like to be named, or if you'd rather stay anonymous.

Please give us a reasonable chance to release a fix before any public write-up.

## Scope

In scope: the code in this repository — the Workers (`apps/`), the packages
(`packages/`), and the connectors (`connectors/`).

Out of scope: anything that needs an already-compromised machine or account,
findings against third-party services the project runs on (report those to
Cloudflare etc.), and reports from automated scanners with no demonstrated
impact.

## Testing safely

If you're probing a running instance, only test a site you own or have
permission to test. Please don't run attacks against other people's connected
sites, and don't use real customer data in a proof of concept.
