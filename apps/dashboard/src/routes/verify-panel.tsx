import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, type Site } from "../lib/api.ts";
import { Banner } from "../ui/Banner.tsx";
import { Button } from "../ui/Button.tsx";
import { CopyField } from "../ui/CopyField.tsx";
import { Tabs } from "../ui/Tabs.tsx";
import { Term } from "../ui/Term.tsx";

type Method = "dns" | "meta" | "file";

const TXT_EXPLAIN =
  "A small text note attached to your domain name. You add it where you manage your domain, for example Cloudflare, Hostinger or GoDaddy.";

/** Ownership proof (SPEC §6). Only verified domains are ever scanned. */
export function VerifyPanel({
  orgId,
  site,
  onVerified,
}: {
  orgId: string;
  site: Site;
  onVerified?: () => void;
}) {
  const [method, setMethod] = useState<Method>("dns");
  const qc = useQueryClient();
  const check = useMutation({
    mutationFn: () =>
      api<{ verified: boolean; reason?: string }>(`/orgs/${orgId}/sites/${site.id}/verify`, {
        body: { method },
      }),
    onSuccess: async (r) => {
      if (!r.verified) return;
      await qc.invalidateQueries({ queryKey: ["sites", orgId] });
      onVerified?.();
    },
  });
  const v = site.verification;
  const result = check.data;

  return (
    <div className="flex flex-col gap-5">
      <p className="text-ink-soft">
        Prove you own <span className="font-mono text-ink">{site.domain}</span> so we can check it
        for problems. Pick whichever is easiest for you.
      </p>
      <Tabs<Method>
        label="Verification method"
        value={method}
        onChange={(m) => {
          setMethod(m);
          check.reset();
        }}
        tabs={[
          {
            id: "dns",
            label: "DNS record",
            content: (
              <div className="flex flex-col gap-4">
                <p className="text-sm text-ink-soft">
                  Add a <Term explain={TXT_EXPLAIN}>TXT record</Term> to{" "}
                  <span className="font-mono">{site.domainAscii}</span> with this value. Changes can
                  take up to an hour.
                </p>
                <CopyField label="TXT value" value={v.dnsTxt} />
              </div>
            ),
          },
          {
            id: "meta",
            label: "Meta tag",
            content: (
              <div className="flex flex-col gap-4">
                <p className="text-sm text-ink-soft">
                  Paste this into the <span className="font-mono">&lt;head&gt;</span> of your
                  homepage. Most site builders have a "custom code" or "header code" setting.
                </p>
                <CopyField label="Meta tag" value={v.metaTag} />
              </div>
            ),
          },
          {
            id: "file",
            label: "File",
            content: (
              <div className="flex flex-col gap-4">
                <p className="text-sm text-ink-soft">
                  Upload a plain text file to your server at this address.
                </p>
                <CopyField label="File path" value={`https://${site.domainAscii}${v.filePath}`} />
                <CopyField label="File content" value={v.fileContent} />
              </div>
            ),
          },
        ]}
      />
      {result && !result.verified ? (
        <Banner tone="attention" title="Not found yet">
          {result.reason}
        </Banner>
      ) : null}
      {result?.verified ? <Banner tone="ok" title="Ownership confirmed" /> : null}
      {check.error ? (
        <Banner
          tone="alert"
          title={check.error instanceof ApiError ? check.error.message : "Check failed"}
        />
      ) : null}
      {!result?.verified ? (
        <Button busy={check.isPending} onClick={() => check.mutate()} className="self-start">
          Check now
        </Button>
      ) : null}
    </div>
  );
}
