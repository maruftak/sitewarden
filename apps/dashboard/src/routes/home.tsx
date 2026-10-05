import { useState, type FormEvent } from "react";
import { Navigate, useNavigate } from "@tanstack/react-router";
import { useMutation } from "@tanstack/react-query";
import { api, ApiError } from "../lib/api.ts";
import { useRefreshSession, useSession } from "../lib/session.ts";
import { pendingInvite } from "../lib/settings.ts";
import { Button } from "../ui/Button.tsx";
import { Field } from "../ui/Field.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";
import { Narrow } from "../ui/Shell.tsx";

/** Sends people to their org, or asks them to create one. RequireSession wraps this. */
export function HomePage() {
  const session = useSession();
  // Signed in to accept an invitation: go back to it.
  const invite = pendingInvite();
  if (invite) return <Navigate to="/invite/$token" params={{ token: invite }} />;
  const first = session.data?.memberships[0];
  if (first) return <Navigate to="/o/$orgId" params={{ orgId: first.orgId }} />;
  return <CreateOrg />;
}

function CreateOrg() {
  const [name, setName] = useState("");
  const refresh = useRefreshSession();
  const navigate = useNavigate();
  const create = useMutation({
    mutationFn: (n: string) => api<{ org: { id: string } }>("/orgs", { body: { name: n } }),
    onSuccess: async ({ org }) => {
      await refresh();
      await navigate({ to: "/o/$orgId", params: { orgId: org.id } });
    },
  });
  function submit(e: FormEvent) {
    e.preventDefault();
    create.mutate(name.trim());
  }
  return (
    <Narrow>
      <PageTitle eyebrow="Welcome" title="Name your workspace">
        Usually your business or agency name. You can add several websites to it and invite your
        team later.
      </PageTitle>
      <Panel>
        <form onSubmit={submit} className="flex flex-col gap-5" noValidate>
          <Field
            label="Organisation name"
            placeholder="e.g. Rahman's Kitchen"
            maxLength={80}
            value={name}
            onChange={(e) => setName(e.target.value)}
            error={
              create.error instanceof ApiError
                ? create.error.message
                : create.error
                  ? "Something went wrong"
                  : null
            }
          />
          <Button type="submit" busy={create.isPending} disabled={!name.trim()}>
            Create workspace
          </Button>
        </form>
      </Panel>
    </Narrow>
  );
}
