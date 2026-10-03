import { useState, type FormEvent } from "react";
import { QRCodeSVG } from "qrcode.react";
import { authClient } from "../lib/auth-client.ts";
import { Button } from "./Button.tsx";
import { CopyField } from "./CopyField.tsx";
import { Field } from "./Field.tsx";
import { PageTitle, Panel } from "./Panel.tsx";
import { Narrow } from "./Shell.tsx";

function secretFrom(uri: string): string {
  try {
    return new URL(uri).searchParams.get("secret") ?? "";
  } catch {
    return "";
  }
}

interface TotpEnrolProps {
  uri: string;
  onVerified: () => void | Promise<void>;
}

/** Scan, then prove the app works with one code. */
export function TotpEnrol({ uri, onVerified }: TotpEnrolProps) {
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function confirm(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const res = await authClient.twoFactor.verifyTotp({ code: code.replace(/\s/g, "") });
    if (res.error) {
      setBusy(false);
      setError("That code didn't match. Check your phone's clock and try the newest code.");
      return;
    }
    await onVerified();
    setBusy(false);
  }

  return (
    <Narrow>
      <PageTitle eyebrow="Authenticator app" title="Scan this code">
        Use any authenticator app, such as Google Authenticator, Microsoft Authenticator or
        1Password.
      </PageTitle>
      <Panel className="flex flex-col gap-6">
        <div className="self-center rounded-xl bg-white p-4 ring-1 ring-rule">
          <QRCodeSVG value={uri} size={184} title="Authenticator setup code" />
        </div>
        <CopyField label="Can't scan? Enter this key instead" value={secretFrom(uri)} />
        <form onSubmit={confirm} className="flex flex-col gap-4" noValidate>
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

/** Starts TOTP setup. Returns the otpauth URI, or an error message. */
export async function startTotp(): Promise<{ uri: string } | { error: string }> {
  const res = await authClient.twoFactor.enable({ method: "totp" });
  if (res.error || !res.data || res.data.method !== "totp") {
    return { error: "We couldn't start setup. Please try again." };
  }
  return { uri: res.data.totpURI };
}
