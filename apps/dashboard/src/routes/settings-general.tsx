import { useState, type FormEvent } from "react";
import { useNavigate } from "@tanstack/react-router";
import { ApiError } from "../lib/api.ts";
import { useWorkspace, useWorkspaceActions } from "../lib/operations.ts";
import { useRefreshSession } from "../lib/session.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { Field } from "../ui/Field.tsx";
import { ApiErrorView, Loading } from "../ui/Guards.tsx";
import { Panel } from "../ui/Panel.tsx";

const errorText = (err: unknown) =>
  err instanceof ApiError ? err.message : err ? "That didn't work. Please try again." : null;

/** Workspace name, the weekly report, data export and deletion (SPEC §10, §12). */
export function GeneralSection({ orgId, owner }: { orgId: string; owner: boolean }) {
  const workspace = useWorkspace(orgId);
  if (workspace.isPending) return <Loading />;
  if (workspace.isError) return <ApiErrorView error={workspace.error} />;
  const w = workspace.data;
  return (
    <div className="flex flex-col gap-6">
      <WorkspaceForm orgId={orgId} name={w.name} weeklyReport={w.weeklyReport} />
      {owner ? (
        <>
          <Panel className="flex flex-col gap-3">
            <h3 className="text-lg font-semibold">Export</h3>
            <p className="text-sm text-ink-soft">
              Everything this workspace holds, as JSON: websites, incidents, the last 14 days of
              security events, lists, scans and the activity log. Keys, tokens and alert settings
              stay out.
            </p>
            <a
              href={`/api/orgs/${orgId}/export`}
              download
              className="self-start text-sm underline underline-offset-4"
            >
              Download workspace data
            </a>
          </Panel>
          <DeleteWorkspace orgId={orgId} name={w.name} />
        </>
      ) : null}
    </div>
  );
}

function WorkspaceForm({
  orgId,
  name,
  weeklyReport,
}: {
  orgId: string;
  name: string;
  weeklyReport: boolean;
}) {
  const { update } = useWorkspaceActions(orgId);
  const [value, setValue] = useState(name);
  const [weekly, setWeekly] = useState(weeklyReport);
  function submit(e: FormEvent) {
    e.preventDefault();
    update.mutate({ name: value.trim(), weeklyReport: weekly });
  }
  return (
    <Panel className="flex flex-col gap-4">
      <h3 className="text-lg font-semibold">Workspace</h3>
      <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
        <Field
          label="Name"
          maxLength={80}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          error={errorText(update.error)}
        />
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5 size-4 accent-ink"
            checked={weekly}
            onChange={(e) => setWeekly(e.target.checked)}
          />
          <span>Email the owners a weekly report every Monday</span>
        </label>
        <div className="flex flex-wrap items-center gap-3">
          <Button
            type="submit"
            variant="secondary"
            busy={update.isPending}
            disabled={!value.trim()}
          >
            Save
          </Button>
          {update.isSuccess ? (
            <span role="status" className="text-sm text-ink-soft">
              Saved
            </span>
          ) : null}
        </div>
      </form>
    </Panel>
  );
}

function DeleteWorkspace({ orgId, name }: { orgId: string; name: string }) {
  const { remove } = useWorkspaceActions(orgId);
  const [typed, setTyped] = useState("");
  const refresh = useRefreshSession();
  const navigate = useNavigate();
  return (
    <Panel className="flex flex-col gap-4 ring-alert/40">
      <h3 className="text-lg font-semibold">Delete this workspace</h3>
      <p className="text-sm text-ink-soft">
        Everyone loses access at once and its website keys stop working. Its data is erased within a
        few days. This can't be undone.
      </p>
      <Field
        label={`Type the workspace's name, "${name}", to confirm`}
        value={typed}
        autoComplete="off"
        onChange={(e) => setTyped(e.target.value)}
      />
      <Button
        variant="danger"
        className="self-start"
        busy={remove.isPending}
        disabled={typed.trim() !== name}
        onClick={() =>
          remove.mutate(typed.trim(), {
            onSuccess: async () => {
              await refresh();
              await navigate({ to: "/" });
            },
          })
        }
      >
        Delete workspace
      </Button>
      {remove.error ? <Banner tone="alert" title={errorText(remove.error) ?? ""} /> : null}
    </Panel>
  );
}
