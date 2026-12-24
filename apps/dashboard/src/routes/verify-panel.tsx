import { useState } from "react";
import type { Site } from "../lib/api.ts";
import { CopyField } from "../ui/CopyField.tsx";
import { Tabs } from "../ui/Tabs.tsx";
import { Term } from "../ui/Term.tsx";

type Method = "dns" | "meta" | "file";

const TXT_EXPLAIN =
  "A small text note attached to your domain name. You add it where you manage your domain, for example Cloudflare, Hostinger or GoDaddy.";

/**
 * Ownership proof without a connection (SPEC §6). Whichever way someone picks,
 * "Check now" finds it: the check looks everywhere.
 */
export function OtherProof({ site }: { site: Site }) {
  const [method, setMethod] = useState<Method>("dns");
  const v = site.verification;
  return (
    <details>
      <summary className="cursor-pointer">Prove that it's yours another way</summary>
      <div className="mt-4 flex flex-col gap-4">
        <p>Do one of these, then press “Check now”.</p>
        <Tabs<Method>
          label="Another way to prove it"
          value={method}
          onChange={setMethod}
          tabs={[
            {
              id: "dns",
              label: "DNS record",
              content: (
                <div className="flex flex-col gap-4">
                  <p>
                    Add a <Term explain={TXT_EXPLAIN}>TXT record</Term> to{" "}
                    <span className="font-mono text-ink">{site.domainAscii}</span> with this value.
                    Changes can take up to an hour.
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
                  <p>
                    Paste this into the <span className="font-mono text-ink">&lt;head&gt;</span> of
                    your homepage.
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
                  <p>Upload a plain text file to your server at this address.</p>
                  <CopyField label="File path" value={`https://${site.domainAscii}${v.filePath}`} />
                  <CopyField label="File content" value={v.fileContent} />
                </div>
              ),
            },
          ]}
        />
      </div>
    </details>
  );
}
