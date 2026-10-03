import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Navigate, useNavigate } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { accountApi, type OAuthProvider } from "../lib/api.ts";
import { authClient } from "../lib/auth-client.ts";
import { loginErrorMessage } from "../lib/login-errors.ts";
import { passkeysSupported, startPasskeyAutofill } from "../lib/passkeys.ts";
import { useRefreshSession, useSession } from "../lib/session.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { Field } from "../ui/Field.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";
import { Narrow } from "../ui/Shell.tsx";
import { Turnstile } from "../ui/Turnstile.tsx";

const PROVIDER_LABEL: Record<OAuthProvider, string> = { google: "Google", github: "GitHub" };

/**
 * Passkey first (button plus browser autofill on the email field), then
 * Google/GitHub, then a one-time email link as the fallback.
 */
export function LoginPage() {
  const session = useSession();
  const refresh = useRefreshSession();
  const navigate = useNavigate();
  const providers = useQuery({ queryKey: ["providers"], queryFn: accountApi.providers });
  const [email, setEmail] = useState("");
  const [token, setToken] = useState<string | null>(null);
  const [sentTo, setSentTo] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(() =>
    loginErrorMessage(new URLSearchParams(window.location.search).get("error")),
  );
  const [busy, setBusy] = useState(false);
  const onToken = useCallback((t: string | null) => setToken(t), []);

  async function signedIn() {
    await refresh();
    await navigate({ to: "/" });
  }
  const onAutofill = useRef(signedIn);
  onAutofill.current = signedIn;

  // Offer saved passkeys in the email field's autofill, once per visit.
  // Silent if unsupported, or cancelled because the passkey button was used.
  useEffect(() => {
    let live = true;
    void startPasskeyAutofill((opts) => authClient.signIn.passkey(opts)).then((ok) => {
      if (ok && live) void onAutofill.current();
    });
    return () => {
      live = false;
    };
  }, []);

  if (session.data) return <Navigate to="/" />;

  async function passkey() {
    setError(null);
    const res = await authClient.signIn.passkey();
    if (res?.error) {
      setError("That passkey didn't work. Try again, or use Google, GitHub or an email link.");
      return;
    }
    await signedIn();
  }

  async function social(provider: OAuthProvider) {
    setError(null);
    const res = await authClient.signIn.social({
      provider,
      callbackURL: "/",
      errorCallbackURL: "/login",
    });
    if (res.error) setError(loginErrorMessage("oauth_start_failed"));
  }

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

  const oauth = providers.data?.oauth ?? [];

  return (
    <Narrow>
      <PageTitle eyebrow="Sign in" title="Is your website OK?">
        Sign in to see who visits, which bots crawl it and every attack attempt, explained plainly.
      </PageTitle>
      <Panel className="flex flex-col gap-6">
        <div className="flex flex-col gap-2">
          <Button type="button" onClick={passkey} disabled={!passkeysSupported()}>
            Sign in with a passkey
          </Button>
          <p className="text-sm text-ink-soft">
            {passkeysSupported()
              ? "Your fingerprint, face or device PIN. Nothing to type, and it can't be phished."
              : "This browser can't use passkeys. Use one of the options below."}
          </p>
        </div>
        {oauth.length ? (
          <div className="flex flex-col gap-2">
            {oauth.map((p) => (
              <Button key={p} variant="secondary" type="button" onClick={() => void social(p)}>
                Continue with {PROVIDER_LABEL[p]}
              </Button>
            ))}
          </div>
        ) : null}
        {error ? <Banner tone="alert" title={error} /> : null}
        <form
          onSubmit={submit}
          className="flex flex-col gap-5 border-t border-rule pt-6"
          noValidate
          aria-labelledby="email-link-heading"
        >
          <h2 id="email-link-heading" className="text-sm font-semibold text-ink-soft">
            Or get a one-time link by email
          </h2>
          <Field
            label="Email address"
            type="email"
            // "webauthn" lets the browser offer saved passkeys in this field's autofill.
            autoComplete="username webauthn"
            inputMode="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            hint="No password. We email you a one-time link."
          />
          <Turnstile onToken={onToken} />
          <Button type="submit" variant="secondary" busy={busy} disabled={!email.includes("@")}>
            Email me a sign-in link
          </Button>
        </form>
      </Panel>
    </Narrow>
  );
}
