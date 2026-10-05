/**
 * Free tools (SPEC §13). Results are built with createElement and
 * textContent only: everything shown comes from someone else's website.
 */
interface TurnstileApi {
  reset(): void;
}

const el = <K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, className?: string) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
};

type Data = Record<string, unknown>;

function findingList(findings: { title: string; detail: string; fix: string; severity: string }[]) {
  const list = el("ul", undefined, "findings");
  for (const f of findings) {
    const item = el("li");
    item.append(el("strong", f.title), el("span", ` (${f.severity})`, "sev"));
    if (f.detail) item.append(el("p", f.detail));
    if (f.fix) item.append(el("p", f.fix, "fix"));
    list.append(item);
  }
  return list;
}

function render(tool: string, data: Data): HTMLElement {
  const box = el("div");
  if (tool === "headers") {
    box.append(
      el(
        "p",
        `Grade ${String(data.grade)}: ${String(data.score)} of 100 for ${String(data.host)}`,
        "big",
      ),
    );
    const findings = data.findings as Parameters<typeof findingList>[0];
    box.append(findings.length ? findingList(findings) : el("p", "Nothing to fix. Well done."));
  } else if (tool === "ssl") {
    const days = Number(data.daysLeft);
    box.append(
      el("p", days < 0 ? "This certificate has expired." : `Expires in ${days} days`, "big"),
      el("p", `Expiry: ${new Date(Number(data.expiresAt)).toISOString().slice(0, 10)}`),
      el("p", `Issuer: ${String(data.issuer)}`),
      el("p", `Covers: ${(data.names as string[]).join(", ")}`),
    );
  } else if (tool === "email") {
    const r = data.records as { spf: string | null; dmarc: string | null; dkim: string[] };
    box.append(
      el("p", `SPF: ${r.spf ?? "missing"}`),
      el("p", `DMARC: ${r.dmarc ?? "missing"}`),
      el(
        "p",
        `DKIM: ${r.dkim.length ? `found (${r.dkim.join(", ")})` : "not found under common names"}`,
      ),
    );
    const findings = data.findings as Parameters<typeof findingList>[0];
    box.append(
      findings.length ? findingList(findings) : el("p", "Your email domain is well protected."),
    );
  } else if (tool === "robots") {
    box.append(
      el(
        "p",
        data.found ? "robots.txt found" : "No robots.txt: every crawler may read the site",
        "big",
      ),
    );
    const table = el("table");
    const head = el("tr");
    head.append(el("th", "Crawler"), el("th", "Home page"), el("th", "Rule from"));
    table.append(head);
    for (const c of data.crawlers as { agent: string; allowed: boolean; group: string }[]) {
      const row = el("tr");
      row.append(el("td", c.agent), el("td", c.allowed ? "Allowed" : "Blocked"), el("td", c.group));
      table.append(row);
    }
    box.append(table);
  } else {
    box.append(
      el("p", `Device: ${String(data.device)}`),
      el("p", `Claims to be: ${data.bot ? String(data.bot) : "a regular browser"}`),
      el("p", data.aiCrawler ? "This is an AI crawler." : "Not a known AI crawler."),
    );
    const domains = data.verifiableBy as string[];
    if (domains.length) {
      box.append(el("p", `A real one resolves (reverse DNS) to: ${domains.join(", ")}`));
    }
  }
  return box;
}

for (const form of document.querySelectorAll<HTMLFormElement>("form[data-tool]")) {
  const out = document.getElementById(form.dataset.output ?? "") as HTMLElement;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const tool = form.dataset.tool ?? "";
    const value = (form.elements.namedItem("value") as HTMLInputElement).value.trim();
    if (!value) return;
    const token =
      (form.querySelector('[name="cf-turnstile-response"]') as HTMLInputElement | null)?.value ??
      "";
    const body = tool === "user-agent" ? { userAgent: value } : { host: value, turnstile: token };
    out.replaceChildren(el("p", "Checking…"));
    try {
      const res = await fetch(`${form.dataset.api}/api/tools/${tool}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = (await res.json()) as Data;
      out.replaceChildren(
        res.ok ? render(tool, data) : el("p", String(data.error ?? "That didn't work."), "error"),
      );
    } catch {
      out.replaceChildren(
        el("p", "We couldn't reach the checker. Try again in a moment.", "error"),
      );
    }
    (window as unknown as { turnstile?: TurnstileApi }).turnstile?.reset();
  });
}
