/** Browser passkey capability checks (WebAuthn). Kept free of React for unit tests. */

interface PublicKeyCredentialStatics {
  isConditionalMediationAvailable?: () => Promise<boolean>;
}

function credentialApi(): PublicKeyCredentialStatics | null {
  const pkc = (globalThis as { PublicKeyCredential?: PublicKeyCredentialStatics })
    .PublicKeyCredential;
  return pkc ?? null;
}

/** True when this browser can create and use passkeys at all. */
export function passkeysSupported(): boolean {
  return credentialApi() !== null && typeof navigator.credentials?.get === "function";
}

/** True when the browser can offer saved passkeys in the email field's autofill. */
export async function autofillAvailable(): Promise<boolean> {
  const check = credentialApi()?.isConditionalMediationAvailable;
  if (!check) return false;
  try {
    return await check();
  } catch {
    return false;
  }
}

export interface PasskeyResult {
  error?: { code?: string; status?: number } | null;
}

/**
 * Starts conditional (autofill) passkey sign-in when the browser supports it.
 * Resolves true only when the user picked a passkey and signed in. Cancelled or
 * aborted ceremonies (e.g. the user pressed the passkey button instead) are
 * expected and stay silent.
 */
export async function startPasskeyAutofill(
  signIn: (opts: { autoFill: true }) => Promise<PasskeyResult | undefined>,
): Promise<boolean> {
  if (!(await autofillAvailable())) return false;
  try {
    const res = await signIn({ autoFill: true });
    return Boolean(res) && !res?.error;
  } catch {
    return false;
  }
}
