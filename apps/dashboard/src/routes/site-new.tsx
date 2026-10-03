import { useState, type FormEvent } from "react";
import { useNavigate, useParams } from "@tanstack/react-router";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, type Site } from "../lib/api.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { CopyField } from "../ui/CopyField.tsx";
import { Field } from "../ui/Field.tsx";
import { PageTitle, Panel } from "../ui/Panel.tsx";
import { Narrow } from "../ui/Shell.tsx";
import { VerifyPanel } from "./verify-panel.tsx";

type Step =
  | { kind: "domain" }
  | { kind: "keys"; site: Site; secretKey: string }
  | { kind: "verify"; site: Site };

const STEPS = ["Website", "Save key", "Confirm ownership"] as const;

function Progress({ index }: { index: number }) {
  return (
    <ol className="flex gap-2" aria-label="Progress">
      {STEPS.map((label, i) => (
        <li
          key={label}
          className="flex flex-1 flex-col gap-1.5"
          aria-current={i === index ? "step" : undefined}
        >
          <span className={`h-1 rounded-full ${i <= index ? "bg-ink" : "bg-rule"}`} />
          <span className={`text-xs ${i === index ? "font-medium text-ink" : "text-ink-faint"}`}>
            {label}
          </span>
        </li>
      ))}
    </ol>
  );
}

export function NewSitePage() {
  const { orgId } = useParams({ from: "/o/$orgId/sites/new" });
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [step, setStep] = useState<Step>({ kind: "domain" });
  const [domain, setDomain] = useState("");
  const [saved, setSaved] = useState(false);

  const create = useMutation({
    mutationFn: (d: string) =>
      api<{ site: Site; secretKey: string }>(`/orgs/${orgId}/sites`, { body: { domain: d } }),
    onSuccess: async ({ site, secretKey }) => {
      await qc.invalidateQueries({ queryKey: ["sites", orgId] });
      setStep({ kind: "keys", site, secretKey });
    },
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    create.mutate(domain.trim());
  }

  const goToSite = (site: Site) =>
    navigate({ to: "/o/$orgId/sites/$siteId", params: { orgId, siteId: site.id } });

  if (step.kind === "keys") {
    return (
      <Narrow>
        <Progress index={1} />
        <PageTitle eyebrow={step.site.domain} title="Save your secret key">
          Server connections use this key to prove they are you. We only store a fingerprint of it,
          so this is the only time you'll see it.
        </PageTitle>
        <Panel className="flex flex-col gap-5">
          <CopyField label="Secret key" value={step.secretKey} secret />
          <Banner tone="attention" title="Keep it private">
            Put it in your password manager or your hosting's secret settings. Never paste it into
            your website's pages.
          </Banner>
          <label className="flex items-start gap-3 text-sm">
            <input
              type="checkbox"
              checked={saved}
              onChange={(e) => setSaved(e.target.checked)}
              className="mt-0.5 size-4 accent-ink"
            />
            <span>I've saved the secret key somewhere safe</span>
          </label>
          <Button disabled={!saved} onClick={() => setStep({ kind: "verify", site: step.site })}>
            Continue
          </Button>
        </Panel>
      </Narrow>
    );
  }

  if (step.kind === "verify") {
    return (
      <Narrow>
        <Progress index={2} />
        <PageTitle eyebrow={step.site.domain} title="Confirm you own it" />
        <Panel className="flex flex-col gap-5">
          <VerifyPanel orgId={orgId} site={step.site} onVerified={() => goToSite(step.site)} />
          <button
            type="button"
            onClick={() => goToSite(step.site)}
            className="self-start text-sm text-ink-soft underline underline-offset-4 hover:text-ink"
          >
            I'll do this later
          </button>
        </Panel>
      </Narrow>
    );
  }

  return (
    <Narrow>
      <Progress index={0} />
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
              create.error instanceof ApiError
                ? create.error.message
                : create.error
                  ? "Something went wrong"
                  : null
            }
          />
          <Button type="submit" busy={create.isPending} disabled={!domain.trim()}>
            Add website
          </Button>
        </form>
      </Panel>
    </Narrow>
  );
}
