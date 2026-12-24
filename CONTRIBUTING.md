# Contributing to SiteWarden

Thanks for taking an interest. SiteWarden is a security tool, so the bar for
changes is a little higher than usual — but the path in is straightforward.

## Getting set up

You need **Node 22+** and **pnpm 11**.

```sh
pnpm install
pnpm demo      # the whole product on your machine, with a sample attack
```

`pnpm demo` is the fastest way to understand what the project does — open
<http://localhost:8020> and look around before changing anything.

## Before you open a pull request

Run the same checks CI runs:

```sh
pnpm lint
pnpm typecheck
pnpm test
```

All three must pass. The connectors also carry PHP and Python tests (under
`connectors/`); if you touch a connector, run its tests too — the commands are
in that connector's README.

A few house rules, drawn from the project's working rules in `SPEC.md` §17:

- **Tests ship with the code.** A new rule, route or connector behaviour comes
  with tests that cover it. Detection rules need at least one positive and one
  negative case.
- **Conventional commits.** `feat:`, `fix:`, `docs:`, `test:`, `refactor:`,
  `chore:`, with a scope where it helps (`fix(ingest): …`).
- **Record decisions.** A design choice that someone might later question goes
  in an ADR under `docs/decisions/`.
- **Never weaken tenant isolation.** Every query through `packages/db` is
  scoped to an org and a site; don't reach around it.
- **No new paid services.** The project runs on free tiers by design. A
  dependency must be MIT/BSD/Apache/ISC (the WordPress plugin may use GPL, as
  WordPress requires).
- **Don't log secrets or customer data**, and no `innerHTML` /
  `dangerouslySetInnerHTML`.

Keep pull requests focused — one change, with its tests and any ADR. If you're
planning something large, open an issue first so we can agree the shape before
you build it.

## How the pieces fit

The [README](README.md) has the architecture and the repo layout.
Design decisions are in [`docs/decisions`](docs/decisions), and the full
specification the project was built from is [`SPEC.md`](SPEC.md).

## Licensing of contributions

The project is licensed under [AGPL-3.0-or-later](LICENSE); the connectors are
MIT (Node, Cloudflare) or GPL-2.0-or-later (WordPress). By contributing, you
agree your contribution is licensed under the same terms as the part of the
tree it lands in.

## Security

Please **do not** open a public issue for a security vulnerability. See
[SECURITY.md](SECURITY.md) for how to report one privately.
