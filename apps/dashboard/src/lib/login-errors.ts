/** Plain-English text for the ?error= codes Better Auth puts on /login after OAuth. */
const MESSAGES: Record<string, string> = {
  email_not_verified:
    "Your Google or GitHub account hasn't verified that email address. Verify it there, or use a passkey or email link.",
  account_not_linked:
    "That email already has an account here. Sign in with a passkey or email link first, then you can use Google or GitHub.",
  access_denied: "Sign-in was cancelled.",
  state_mismatch: "That sign-in link expired. Please try again.",
};

const FALLBACK = "We couldn't sign you in with that provider. Please try again.";

export function loginErrorMessage(code: string | null | undefined): string | null {
  if (!code) return null;
  return MESSAGES[code] ?? FALLBACK;
}
