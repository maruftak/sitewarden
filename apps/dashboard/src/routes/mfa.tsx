import { useState, type FormEvent } from "react";
import { Navigate, useNavigate } from "@tanstack/react-router";
import { authClient } from "../lib/auth-client.ts";
import { useRefreshSession, useSession } from "../lib/session.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { Field } from "../ui/Field.tsx";
import { Loading } from "../ui/Guards.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";
import { Narrow } from "../ui/Shell.tsx";

/** Step-up after a magic-link or OAuth sign-in for users who have a second factor. */
export function MfaPage() {
  const session = useSession();
  const refresh = useRefreshSession();
  const navigate = useNavigate();
  const [code, setCode] = useState("");
  const [backup, setBackup] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (session.isPending) return <Loading />;
  if (!session.data) return <Navigate to="/login" />;
  if (session.data.mfa.verified) return <Navigate to="/" />;
  const hasTotp = session.data.user.twoFactorEnabled;

  async function done() {
    await refresh();
    await navigate({ to: "/" });
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const res = backup
      ? await authClient.twoFactor.verifyBackupCode({ code: code.trim() })
      : await authClient.twoFactor.verifyTotp({ code: code.replace(/\s/g, "") });
    setBusy(false);
    if (res.error) {
      setError(
        res.error.status === 429
          ? "Too many attempts. Please wait a few minutes."
          : "That code didn't match. Try the newest one.",
      );
      return;
    }
    await done();
  }

  async function passkey() {
    setError(null);
    const res = await authClient.signIn.passkey();
    if (res?.error) {
      setError("That passkey didn't work.");
      return;
    }
    await done();
  }

  return (
    <Narrow>
      <PageTitle eyebrow="One more step" title="Confirm it's you">
        Your account is protected by a second factor. This keeps your sites' security data safe even
        if someone gets into your email.
      </PageTitle>
      <Panel>
        <div className="flex flex-col gap-5">
          {hasTotp ? (
            <form onSubmit={submit} className="flex flex-col gap-5" noValidate>
              <Field
                label={backup ? "Backup code" : "6-digit code from your authenticator app"}
                autoComplete="one-time-code"
                inputMode={backup ? "text" : "numeric"}
                mono
                value={code}
                onChange={(e) => setCode(e.target.value)}
                error={error}
              />
              <Button type="submit" busy={busy} disabled={code.trim().length < 6}>
                Confirm
              </Button>
              <button
                type="button"
                onClick={() => setBackup((v) => !v)}
                className="self-start text-sm text-ink-soft underline underline-offset-4 hover:text-ink"
              >
                {backup
                  ? "Use your authenticator app instead"
                  : "Lost your phone? Use a backup code"}
              </button>
            </form>
          ) : null}
          <Button variant="secondary" type="button" onClick={passkey}>
            Use a passkey
          </Button>
          {!hasTotp && error ? <Banner tone="alert" title={error} /> : null}
        </div>
      </Panel>
    </Narrow>
  );
}
