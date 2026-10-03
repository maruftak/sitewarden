import { useState } from "react";
import { Navigate, useNavigate } from "@tanstack/react-router";
import { accountApi } from "../lib/api.ts";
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

/** Owners and admins must enrol TOTP or a passkey before acting (SPEC §12). */
export function SecuritySetupPage() {
  const session = useSession();
  const refresh = useRefreshSession();
  const navigate = useNavigate();
  const [step, setStep] = useState<Step>({ kind: "choose" });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (session.isPending) return <Loading />;
  if (!session.data) return <Navigate to="/login" />;
  if (session.data.mfa.enrolled && step.kind === "choose") return <Navigate to="/" />;

  /** The first factor is on: hand out the backup codes that go with it. */
  async function showCodes() {
    await refresh();
    try {
      const { codes } = await accountApi.makeBackupCodes();
      setStep({ kind: "codes", codes });
    } catch {
      await navigate({ to: "/" });
    }
  }

  async function beginTotp() {
    setBusy(true);
    setError(null);
    const res = await startTotp();
    setBusy(false);
    if ("error" in res) setError(res.error);
    else setStep({ kind: "totp", uri: res.uri });
  }

  async function addPasskey() {
    setError(null);
    const res = await authClient.passkey.addPasskey();
    if (res?.error) {
      setError("Passkey setup was cancelled or isn't supported on this device.");
      return;
    }
    await showCodes();
  }

  if (step.kind === "codes") {
    return <BackupCodesStep codes={step.codes} onDone={() => void navigate({ to: "/" })} />;
  }
  if (step.kind === "totp") return <TotpEnrol uri={step.uri} onVerified={showCodes} />;

  return (
    <Narrow>
      <PageTitle eyebrow="Protect your account" title="Add a second sign-in step">
        This account can change security settings for your sites, so it needs more than an email
        link. Pick one; you can add the other later.
      </PageTitle>
      <div className="flex flex-col gap-3">
        <Panel className="flex flex-col gap-3">
          <h2 className="text-lg font-semibold">Passkey</h2>
          <p className="text-ink-soft">
            Use your fingerprint, face or device PIN. The strongest option, and nothing to type.
          </p>
          <Button variant="secondary" onClick={addPasskey}>
            Set up a passkey
          </Button>
        </Panel>
        <Panel className="flex flex-col gap-3">
          <h2 className="text-lg font-semibold">Authenticator app</h2>
          <p className="text-ink-soft">
            A 6-digit code from an app on your phone that changes every 30 seconds.
          </p>
          <Button variant="secondary" busy={busy} onClick={beginTotp}>
            Set up an authenticator app
          </Button>
        </Panel>
        {error ? <Banner tone="alert" title={error} /> : null}
      </div>
    </Narrow>
  );
}
