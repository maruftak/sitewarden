import { useCallback, useState, type FormEvent } from "react";
import { Navigate, useNavigate } from "@tanstack/react-router";
import { authClient, OAUTH_PROVIDERS } from "../lib/auth-client.ts";
import { useRefreshSession, useSession } from "../lib/session.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { Field } from "../ui/Field.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";
import { Narrow } from "../ui/Shell.tsx";
import { Turnstile } from "../ui/Turnstile.tsx";

const PROVIDER_LABEL = { google: "Google", github: "GitHub" } as const;

export function LoginPage() {
  const session = useSession();
  const refresh = useRefreshSession();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [token, setToken] = useState<string | null>(null);
  const [sentTo, setSentTo] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const onToken = useCallback((t: string | null) => setToken(t), []);

  if (session.data) return <Navigate to="/" />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!token) {
      setError("Please wait for the security check to finish.");
      return;
    }
    setBusy(true);
    const res = await authClient.signIn.magicLink(
      { email: email.trim(), callbackURL: "/" },
      { headers: { "x-captcha-response": token } },
    );
    setBusy(false);
    if (res.error) {
      setError(
        res.error.status === 429
          ? "Too many attempts. Please wait a few minutes."
          : "We couldn't send the link. Please try again.",
      );
      return;
    }
    setSentTo(email.trim());
  }

  async function passkey() {
    setError(null);
    const res = await authClient.signIn.passkey();
    if (res?.error) {
      setError("That passkey didn't work. Try again or use an email link.");
      return;
    }
    await refresh();
    await navigate({ to: "/" });
  }

  if (sentTo) {
    return (
      <Narrow>
        <PageTitle eyebrow="Check your inbox" title="We sent you a sign-in link">
          It went to <strong className="font-medium text-ink">{sentTo}</strong>. It works once and
          expires in 10 minutes.
        </PageTitle>
        <Button variant="secondary" onClick={() => setSentTo(null)}>
          Use a different email
        </Button>
      </Narrow>
    );
  }

  return (
    <Narrow>
      <PageTitle eyebrow="Sign in" title="Is your website OK?">
        Sign in to see who visits, which bots crawl it and every attack attempt, explained plainly.
      </PageTitle>
      <Panel>
        <form onSubmit={submit} className="flex flex-col gap-5" noValidate>
          <Field
            label="Email address"
            type="email"
            autoComplete="email"
            inputMode="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            hint="No password. We email you a one-time link."
          />
          <Turnstile onToken={onToken} />
          {error ? <Banner tone="alert" title={error} /> : null}
          <Button type="submit" busy={busy} disabled={!email.includes("@")}>
            Email me a sign-in link
          </Button>
        </form>
        <div className="mt-6 flex flex-col gap-2 border-t border-rule pt-6">
          <Button variant="secondary" type="button" onClick={passkey}>
            Sign in with a passkey
          </Button>
          {OAUTH_PROVIDERS.map((p) => (
            <Button
              key={p}
              variant="secondary"
              type="button"
              onClick={() => authClient.signIn.social({ provider: p, callbackURL: "/" })}
            >
              Continue with {PROVIDER_LABEL[p]}
            </Button>
          ))}
        </div>
      </Panel>
    </Narrow>
  );
}
