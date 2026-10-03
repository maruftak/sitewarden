import { useState, type FormEvent } from "react";
import { Navigate, useNavigate } from "@tanstack/react-router";
import { QRCodeSVG } from "qrcode.react";
import { authClient } from "../lib/auth-client.ts";
import { useRefreshSession, useSession } from "../lib/session.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { CopyField } from "../ui/CopyField.tsx";
import { Field } from "../ui/Field.tsx";
import { Loading } from "../ui/Guards.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";
import { Narrow } from "../ui/Shell.tsx";

type Step =
  | { kind: "choose" }
  | { kind: "totp"; uri: string; backupCodes: string[] }
  | { kind: "backup"; codes: string[] };

function secretFrom(uri: string): string {
  try {
    return new URL(uri).searchParams.get("secret") ?? "";
  } catch {
    return "";
  }
}

/** Owners and admins must enrol TOTP or a passkey before acting (SPEC §12). */
export function SecuritySetupPage() {
  const session = useSession();
  const refresh = useRefreshSession();
  const navigate = useNavigate();
  const [step, setStep] = useState<Step>({ kind: "choose" });
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (session.isPending) return <Loading />;
  if (!session.data) return <Navigate to="/login" />;
  if (session.data.mfa.enrolled && step.kind === "choose") return <Navigate to="/" />;

  async function startTotp() {
    setBusy(true);
    setError(null);
    const res = await authClient.twoFactor.enable({ method: "totp" });
    setBusy(false);
    if (res.error || !res.data || res.data.method !== "totp") {
      setError("We couldn't start setup. Please try again.");
      return;
    }
    setStep({ kind: "totp", uri: res.data.totpURI, backupCodes: res.data.backupCodes });
  }

  async function confirmTotp(e: FormEvent) {
    e.preventDefault();
    if (step.kind !== "totp") return;
    setBusy(true);
    setError(null);
    const res = await authClient.twoFactor.verifyTotp({ code: code.replace(/\s/g, "") });
    setBusy(false);
    if (res.error) {
      setError("That code didn't match. Check your phone's clock and try the newest code.");
      return;
    }
    await refresh();
    setStep({ kind: "backup", codes: step.backupCodes });
  }

  async function addPasskey() {
    setError(null);
    const res = await authClient.passkey.addPasskey();
    if (res?.error) {
      setError("Passkey setup was cancelled or isn't supported on this device.");
      return;
    }
    await refresh();
    await navigate({ to: "/" });
  }

  if (step.kind === "backup") {
    return (
      <Narrow>
        <PageTitle eyebrow="Two-factor is on" title="Save your backup codes">
          Each code works once if you lose your phone. Keep them somewhere safe, like a password
          manager.
        </PageTitle>
        <Panel className="flex flex-col gap-5">
          <CopyField label="Backup codes" value={step.codes.join("\n")} secret />
          <Button onClick={() => navigate({ to: "/" })}>I've saved them, continue</Button>
        </Panel>
      </Narrow>
    );
  }

  if (step.kind === "totp") {
    return (
      <Narrow>
        <PageTitle eyebrow="Authenticator app" title="Scan this code">
          Use any authenticator app, such as Google Authenticator, Microsoft Authenticator or
          1Password.
        </PageTitle>
        <Panel className="flex flex-col gap-6">
          <div className="self-center rounded-xl bg-white p-4 ring-1 ring-rule">
            <QRCodeSVG value={step.uri} size={184} title="Authenticator setup code" />
          </div>
          <CopyField label="Can't scan? Enter this key instead" value={secretFrom(step.uri)} />
          <form onSubmit={confirmTotp} className="flex flex-col gap-4" noValidate>
            <Field
              label="Enter the 6-digit code it shows"
              inputMode="numeric"
              autoComplete="one-time-code"
              mono
              value={code}
              onChange={(e) => setCode(e.target.value)}
              error={error}
            />
            <Button type="submit" busy={busy} disabled={code.replace(/\s/g, "").length !== 6}>
              Turn on two-factor
            </Button>
          </form>
        </Panel>
      </Narrow>
    );
  }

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
          <Button variant="secondary" busy={busy} onClick={startTotp}>
            Set up an authenticator app
          </Button>
        </Panel>
        {error ? <Banner tone="alert" title={error} /> : null}
      </div>
    </Narrow>
  );
}
