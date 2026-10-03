import type { ReactNode } from "react";
import { Navigate } from "@tanstack/react-router";
import { ApiError } from "../lib/api.ts";
import { passkeysSupported } from "../lib/passkeys.ts";
import { useSession } from "../lib/session.ts";
import { Banner } from "./Banner.tsx";

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <div role="status" className="flex flex-col gap-3" aria-label={label}>
      <div className="h-8 w-48 animate-pulse rounded-md bg-paper-sunk" />
      <div className="h-24 animate-pulse rounded-2xl bg-paper-sunk" />
    </div>
  );
}

/**
 * Signed in and second factor satisfied, or redirect to the step that is
 * missing. Offers "add a passkey" once per session when the browser can.
 */
export function RequireSession({ children }: { children: ReactNode }) {
  const session = useSession();
  if (session.isPending) return <Loading />;
  if (session.isError)
    return (
      <Banner tone="alert" title="We couldn't reach the server">
        Check your connection and refresh.
      </Banner>
    );
  if (!session.data) return <Navigate to="/login" />;
  if (!session.data.mfa.verified) return <Navigate to="/mfa" />;
  if (session.data.passkeyPrompt && passkeysSupported()) return <Navigate to="/welcome/passkey" />;
  return <>{children}</>;
}

/** Turns API guard codes into the right next step. */
export function ApiErrorView({ error }: { error: unknown }) {
  if (error instanceof ApiError) {
    if (error.status === 401) return <Navigate to="/login" />;
    if (error.code === "mfa_required") return <Navigate to="/mfa" />;
    if (error.code === "mfa_setup_required") return <Navigate to="/setup/security" />;
    if (error.status === 404)
      return (
        <Banner tone="info" title="Not found">
          It may have been removed, or you may not have access.
        </Banner>
      );
    return <Banner tone="alert" title={error.message} />;
  }
  return (
    <Banner tone="alert" title="Something went wrong">
      Refresh the page and try again.
    </Banner>
  );
}
