import { useEffect } from "react";
import { Link, Navigate, useNavigate, useParams } from "@tanstack/react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { authClient } from "../lib/auth-client.ts";
import { api, ApiError, setCsrfToken } from "../lib/api.ts";
import { useRefreshSession, useSession } from "../lib/session.ts";
import { rememberInvite, ROLE_EXPLAIN, ROLE_LABEL, type Role } from "../lib/settings.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { Loading } from "../ui/Guards.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";
import { Narrow } from "../ui/Shell.tsx";

interface InvitationPreview {
  orgName: string;
  role: Role;
  email: string;
  emailMatches: boolean;
}

/**
 * Accepting an invitation. Signed-out visitors are sent to sign in and come
 * back here afterwards (the token waits in session storage).
 */
export function InvitePage() {
  const { token } = useParams({ from: "/invite/$token" });
  const session = useSession();
  useEffect(() => {
    if (session.data === null || (session.data && !session.data.mfa.verified))
      rememberInvite(token);
  }, [session.data, token]);

  if (session.isPending) return <Loading />;
  if (session.isError) {
    return (
      <Banner tone="alert" title="We couldn't reach the server">
        Check your connection and refresh.
      </Banner>
    );
  }
  if (!session.data) {
    return (
      <Narrow>
        <PageTitle eyebrow="Invitation" title="You've been invited">
          Sign in with the email address the invitation was sent to. You'll come straight back here
          to accept it.
        </PageTitle>
        <Link
          to="/login"
          className="inline-flex min-h-11 items-center justify-center self-start rounded-lg bg-ink px-4 font-medium text-paper shadow-raised hover:bg-ink/90"
        >
          Sign in to accept
        </Link>
      </Narrow>
    );
  }
  if (!session.data.mfa.verified) return <Navigate to="/mfa" />;
  return <Accept token={token} signedInAs={session.data.user.email} />;
}

function Accept({ token, signedInAs }: { token: string; signedInAs: string }) {
  const navigate = useNavigate();
  const refresh = useRefreshSession();
  const qc = useQueryClient();
  const preview = useQuery({
    queryKey: ["invitation", token],
    queryFn: () =>
      api<{ invitation: InvitationPreview }>("/invitations/lookup", { body: { token } }).then(
        (r) => r.invitation,
      ),
    retry: false,
  });
  const accept = useMutation({
    mutationFn: () => api<{ org: { id: string } }>("/invitations/accept", { body: { token } }),
    onSuccess: async ({ org }) => {
      rememberInvite(null);
      await refresh();
      await navigate({ to: "/o/$orgId", params: { orgId: org.id } });
    },
  });

  async function switchAccount() {
    rememberInvite(token);
    await authClient.signOut();
    setCsrfToken(null);
    qc.clear();
    await navigate({ to: "/login" });
  }

  if (preview.isPending) return <Loading />;
  if (preview.isError) {
    rememberInvite(null);
    const gone = preview.error instanceof ApiError && preview.error.status === 404;
    return (
      <Narrow>
        <PageTitle
          eyebrow="Invitation"
          title={gone ? "This invitation can't be used" : "Something went wrong"}
        >
          {gone
            ? "It has expired, was cancelled, or was already accepted. Ask whoever invited you to send a new one."
            : "Refresh the page and try again."}
        </PageTitle>
        <Link to="/" className="self-start text-sm underline underline-offset-4">
          Go to your dashboard
        </Link>
      </Narrow>
    );
  }
  const inv = preview.data;
  return (
    <Narrow>
      <PageTitle eyebrow="Invitation" title={`Join ${inv.orgName}`}>
        You've been invited as {/^[aeiou]/i.test(inv.role) ? "an" : "a"}{" "}
        {ROLE_LABEL[inv.role].toLowerCase()}.
      </PageTitle>
      <Panel className="flex flex-col gap-4">
        <p className="text-sm text-ink-soft">{ROLE_EXPLAIN[inv.role]}</p>
        {inv.emailMatches ? (
          <div className="flex flex-wrap gap-2">
            <Button busy={accept.isPending} onClick={() => accept.mutate()}>
              Accept and open {inv.orgName}
            </Button>
            <Button
              variant="quiet"
              onClick={async () => {
                rememberInvite(null);
                await navigate({ to: "/" });
              }}
            >
              Not now
            </Button>
          </div>
        ) : (
          <>
            <Banner tone="attention" title="This invitation is for a different email address">
              It was sent to <span className="font-mono break-all">{inv.email}</span>, and you're
              signed in as <span className="font-mono break-all">{signedInAs}</span>.
            </Banner>
            <Button variant="secondary" onClick={switchAccount}>
              Sign in as {inv.email}
            </Button>
          </>
        )}
        {accept.error ? (
          <Banner
            tone="alert"
            title={
              accept.error instanceof ApiError
                ? accept.error.message
                : "That didn't work. Please try again."
            }
          />
        ) : null}
      </Panel>
    </Narrow>
  );
}
