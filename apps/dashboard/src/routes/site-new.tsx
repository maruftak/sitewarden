import { useState, type FormEvent } from "react";
import { useNavigate, useParams } from "@tanstack/react-router";
import { ApiError } from "../lib/api.ts";
import { useAddSite } from "../lib/connect.ts";
import { Button } from "../ui/Button.tsx";
import { Field } from "../ui/Field.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";
import { Narrow } from "../ui/Shell.tsx";

/** One question. Everything else happens on the new site's Connect page. */
export function NewSitePage() {
  const { orgId } = useParams({ from: "/o/$orgId/sites/new" });
  const navigate = useNavigate();
  const [domain, setDomain] = useState("");
  const add = useAddSite(orgId);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const added = await add.mutateAsync(domain.trim()).catch(() => null);
    if (added)
      await navigate({
        to: "/o/$orgId/sites/$siteId/connect",
        params: { orgId, siteId: added.site.id },
      });
  }

  return (
    <Narrow>
      <PageTitle eyebrow="Add a website" title="Which website?">
        Enter its address. International names like letsgotürkiye.com work too.
      </PageTitle>
      <Panel>
        <form onSubmit={submit} className="flex flex-col gap-5" noValidate>
          <Field
            label="Website address"
            placeholder="example.com"
            autoComplete="url"
            inputMode="url"
            mono
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            error={
              add.error instanceof ApiError
                ? add.error.message
                : add.error
                  ? "Something went wrong"
                  : null
            }
          />
          <Button type="submit" busy={add.isPending} disabled={!domain.trim()}>
            Add website
          </Button>
        </form>
      </Panel>
    </Narrow>
  );
}
