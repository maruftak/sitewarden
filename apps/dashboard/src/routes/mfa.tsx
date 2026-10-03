import { useState, type FormEvent } from "react";
import { Navigate, useNavigate } from "@tanstack/react-router";
import { accountApi, ApiError } from "../lib/api.ts";
import { authClient } from "../lib/auth-client.ts";
import { useRefreshSession, useSession } from "../lib/session.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { Field } from "../ui/Field.tsx";
import { Loading } from "../ui/Guards.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";
import { Narrow } from "../ui/Shell.tsx";

function recoverError(err: unknown): string {
  if (err instanceof ApiError && err.status === 429)
    return "Too many attempts. Please wait a few minutes.";
  return "That backup code didn't work. Each code works once.";
}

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
  const showCodeForm = hasTotp || backup;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    if (backup) {
      try {
        await accountApi.recover(code);
        await refresh();
        await navigate({ to: "/recover/new-factor" });
      } catch (err) {
        setBusy(false);
        setError(recoverError(err));
      }
      return;
    }
    const res = await authClient.twoFactor.verifyTotp({ code: code.replace(/\s/g, "") });
    setBusy(false);
    if (res.error) {
      setError(
        res.error.status === 429
          ? "Too many attempts. Please wait a few minutes."
          : "That code didn't match. Try the newest one.",
      );
      return;
    }
    await refresh();
    await navigate({ to: "/" });
  }

  async function passkey() {
    setError(null);
    const res = await authClient.signIn.passkey();
    if (res?.error) {
      setError("That passkey didn't work.");
      return;
    }
    await refresh();
    await navigate({ to: "/" });
  }

  function toggleBackup() {
    setBackup((v) => !v);
    setCode("");
    setError(null);
  }

  return (
    <Narrow>
      <PageTitle eyebrow="One more step" title="Confirm it's you">
        Your account is protected by a second factor. This keeps your sites' security data safe even
        if someone gets into your email.
      </PageTitle>
      <Panel>
        <div className="flex flex-col gap-5">
          {showCodeForm ? (
            <form onSubmit={submit} className="flex flex-col gap-5" noValidate>
              <Field
                label={backup ? "Backup code" : "6-digit code from your authenticator app"}
                autoComplete="one-time-code"
                inputMode={backup ? "text" : "numeric"}
                mono
                value={code}
                onChange={(e) => setCode(e.target.value)}
                error={error}
                hint={
                  backup
                    ? "We'll tell your workspace owners a backup code was used, then help you set up a new second step."
                    : undefined
                }
              />
              <Button type="submit" busy={busy} disabled={code.trim().length < 6}>
                {backup ? "Use backup code" : "Confirm"}
              </Button>
            </form>
          ) : null}
          {backup ? null : (
            <Button variant="secondary" type="button" onClick={passkey}>
              Use a passkey
            </Button>
          )}
          <button
            type="button"
            onClick={toggleBackup}
            className="self-start text-sm text-ink-soft underline underline-offset-4 hover:text-ink"
          >
            {backup ? "Go back" : "Lost your phone? Use a backup code"}
          </button>
          {!showCodeForm && error ? <Banner tone="alert" title={error} /> : null}
        </div>
      </Panel>
    </Narrow>
  );
}
