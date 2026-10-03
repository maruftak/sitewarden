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

/** Shown once per session after a sign-in that didn't use a passkey. Always skippable. */
export function PasskeyPromptPage() {
  const session = useSession();
  const refresh = useRefreshSession();
  const navigate = useNavigate();
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (codes) return <BackupCodesStep codes={codes} onDone={() => void navigate({ to: "/" })} />;
  if (session.isPending) return <Loading />;
  if (!session.data) return <Navigate to="/login" />;
  if (!session.data.mfa.verified) return <Navigate to="/mfa" />;
  if (!session.data.passkeyPrompt) return <Navigate to="/" />;
  const hadCodes = session.data.mfa.backupCodesLeft > 0;

  async function add() {
    setError(null);
    setBusy(true);
    const res = await authClient.passkey.addPasskey();
    if (res?.error) {
      setBusy(false);
      setError("Passkey setup was cancelled or isn't supported on this device.");
      return;
    }
    if (!hadCodes) {
      // A first strong factor comes with backup codes.
      const made = await accountApi.makeBackupCodes().catch(() => null);
      await refresh();
      if (made) {
        setCodes(made.codes);
        return;
      }
    }
    await refresh();
    await navigate({ to: "/" });
  }

  async function skip() {
    setBusy(true);
    await accountApi.skipPasskeyPrompt().catch(() => null);
    await refresh();
    await navigate({ to: "/" });
  }

  return (
    <Narrow>
      <PageTitle eyebrow="Faster next time" title="Add a passkey so you don't need email next time">
        Sign in with your fingerprint, face or device PIN. It's quicker than waiting for an email,
        and it can't be phished.
      </PageTitle>
      <Panel className="flex flex-col gap-3">
        <Button onClick={add} busy={busy}>
          Add a passkey
        </Button>
        <Button variant="quiet" onClick={skip} disabled={busy}>
          Skip for now
        </Button>
        {error ? <Banner tone="alert" title={error} /> : null}
      </Panel>
    </Narrow>
  );
}
