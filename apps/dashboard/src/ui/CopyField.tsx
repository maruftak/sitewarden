import { useState } from "react";

/** A machine value (key, record, tag) shown in mono with a copy button. */
export function CopyField({
  label,
  value,
  secret = false,
}: {
  label: string;
  value: string;
  secret?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }
  return (
    <div className="flex flex-col gap-1.5">
      <span className="text-sm font-medium text-ink">{label}</span>
      <div
        className={`flex items-stretch overflow-hidden rounded-lg ring-1 ${secret ? "ring-attention" : "ring-rule-strong"}`}
      >
        <code className="min-w-0 flex-1 overflow-x-auto bg-paper-sunk px-3 py-2.5 font-mono text-[0.85rem] leading-relaxed break-all whitespace-pre-wrap text-ink">
          {value}
        </code>
        <button
          type="button"
          onClick={copy}
          className="shrink-0 border-l border-rule bg-paper-raised px-3 text-sm font-medium text-ink-soft transition-colors hover:text-ink"
        >
          <span aria-live="polite">{copied ? "Copied" : "Copy"}</span>
          <span className="sr-only"> {label}</span>
        </button>
      </div>
    </div>
  );
}
