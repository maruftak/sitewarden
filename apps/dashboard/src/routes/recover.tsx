import { useState } from "react";
import { Navigate, useNavigate } from "@tanstack/react-router";
import { accountApi, ApiError } from "../lib/api.ts";
import { authClient } from "../lib/auth-client.ts";
import { useRefreshSession, useSession } from "../lib/session.ts";
import { BackupCodesStep } from "../ui/BackupCodes.tsx";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { Loading } from "../ui/Guards.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";
import { Narrow } from "../ui/Shell.tsx";
import { startTotp, TotpEnrol } from "../ui/TotpEnrol.tsx";

type Step = { kind: "choose" } | { kind: "totp"; uri: string } | { kind: "codes"; codes: string[] };

/** After a backup code: replace the lost factor, then issue a fresh set of codes. */
export function RecoverNewFactorPage() {
  const session = useSession();
  const refresh = useRefreshSession();
  const navigate = useNavigate();
  const [step, setStep] = useState<Step>({ kind: "choose" });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (session.isPending) return <Loading />;
  if (!session.data) return <Navigate to="/login" />;
  if (!session.data.mfa.verified) return <Navigate to="/mfa" />;
  const hasTotp = session.data.mfa.totp;

  async function newCodes() {
    await refresh();
    try {
      const { codes } = await accountApi.makeBackupCodes();
      setStep({ kind: "codes", codes });
    } catch (err) {
      setError(
        err instanceof ApiError && err.code === "reauth_required"
          ? "Your new factor is set up. Make new backup codes from a fresh sign-in."
          : "Your new factor is set up, but we couldn't make new backup codes.",
      );
      setStep({ kind: "choose" });
    }
  }

  async function addPasskey() {
    setError(null);
    const res = await authClient.passkey.addPasskey();
    if (res?.error) {
      setError("Passkey setup was cancelled or isn't supported on this device.");
      return;
    }
    await newCodes();
  }

  /** The old app is on the lost phone: remove it, then enrol the new one. */
  async function replaceApp() {
    setError(null);
    setBusy(true);
    if (hasTotp) {
      const off = await authClient.twoFactor.disable({});
      if (off.error) {
        setBusy(false);
        setError("Please sign in again and use a new backup code, then try this straight away.");
        return;
      }
    }
    const res = await startTotp();
    setBusy(false);
    if ("error" in res) setError(res.error);
    else setStep({ kind: "totp", uri: res.uri });
  }

  if (step.kind === "codes") {
    return (
      <BackupCodesStep
        eyebrow="New codes"
        codes={step.codes}
        onDone={() => void navigate({ to: "/" })}
      />
    );
  }
  if (step.kind === "totp") return <TotpEnrol uri={step.uri} onVerified={newCodes} />;

  return (
    <Narrow>
      <PageTitle eyebrow="You're in" title="Set up a new second step">
        You used a backup code. We've emailed your workspace owners (or you, if you're the only
        owner) so nobody is surprised. Now replace what you lost.
      </PageTitle>
      <div className="flex flex-col gap-3">
        <Panel className="flex flex-col gap-3">
          <h2 className="text-lg font-semibold">Passkey on this device</h2>
          <p className="text-ink-soft">Your fingerprint, face or device PIN.</p>
          <Button variant="secondary" onClick={addPasskey}>
            Add a passkey
          </Button>
        </Panel>
        <Panel className="flex flex-col gap-3">
          <h2 className="text-lg font-semibold">New authenticator app</h2>
          <p className="text-ink-soft">
            {hasTotp
              ? "This turns off the app on your old phone and sets up a new one."
              : "A 6-digit code from an app on your phone."}
          </p>
          <Button variant="secondary" busy={busy} onClick={replaceApp}>
            Set up a new authenticator app
          </Button>
        </Panel>
        {error ? <Banner tone="alert" title={error} /> : null}
        <Button variant="quiet" onClick={() => void navigate({ to: "/" })}>
          I'll do this later
        </Button>
      </div>
    </Narrow>
  );
}
