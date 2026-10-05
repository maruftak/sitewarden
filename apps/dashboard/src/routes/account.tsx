import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { ApiError, setCsrfToken } from "../lib/api.ts";
import { useDeleteAccount } from "../lib/operations.ts";
import { useSession } from "../lib/session.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { Field } from "../ui/Field.tsx";
import { Loading } from "../ui/Guards.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";

const CONFIRM = "delete my account";

/** Your own data (UK GDPR art. 15, 17 and 20): download it, or delete the account. */
export function AccountPage() {
  const session = useSession();
  const remove = useDeleteAccount();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [typed, setTyped] = useState("");
  if (session.isPending || !session.data) return <Loading />;

  async function deleteAccount() {
    remove.mutate(undefined, {
      onSuccess: async () => {
        setCsrfToken(null);
        qc.clear();
        await navigate({ to: "/login" });
      },
    });
  }

  return (
    <div className="animate-rise flex flex-col gap-8">
      <Link to="/" className="self-start text-sm text-ink-soft hover:text-ink">
        ← Dashboard
      </Link>
      <PageTitle eyebrow="Your account" title={session.data.user.email}>
        Your sign-in methods, and the data we hold about you.
      </PageTitle>
      <Panel className="flex flex-col gap-3">
        <h2 className="text-lg font-semibold">Sign-in and security</h2>
        <p className="text-sm text-ink-soft">Two-factor sign-in, passkeys and backup codes.</p>
        <Link to="/setup/security" className="self-start text-sm underline underline-offset-4">
          Manage sign-in methods
        </Link>
      </Panel>
      <Panel className="flex flex-col gap-3">
        <h2 className="text-lg font-semibold">Your data</h2>
        <p className="text-sm text-ink-soft">
          A copy of what we hold about you: your account, workspaces, recent sign-ins and passkeys.
          Workspace data is exported by its owners from Settings.
        </p>
        <a
          href="/api/account/export"
          download
          className="self-start text-sm underline underline-offset-4"
        >
          Download my data
        </a>
      </Panel>
      <Panel className="flex flex-col gap-4 ring-alert/40">
        <h2 className="text-lg font-semibold">Delete my account</h2>
        <p className="text-sm text-ink-soft">
          This removes your account and signs you out everywhere. Workspaces where you're the only
          member are deleted too. If you're the only owner of a team, make someone else an owner
          first.
        </p>
        <Field
          label={`Type "${CONFIRM}" to confirm`}
          value={typed}
          autoComplete="off"
          onChange={(e) => setTyped(e.target.value)}
        />
        <Button
          variant="danger"
          className="self-start"
          busy={remove.isPending}
          disabled={typed.trim().toLowerCase() !== CONFIRM}
          onClick={deleteAccount}
        >
          Delete my account
        </Button>
        {remove.error ? (
          <Banner
            tone="alert"
            title={
              remove.error instanceof ApiError
                ? remove.error.message
                : "That didn't work. Try again."
            }
          />
        ) : null}
      </Panel>
    </div>
  );
}
