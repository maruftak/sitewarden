import { useState } from "react";

/** A machine value (key, record, tag) shown in mono with a copy button. */
export function CopyField({
  label,
  value,
  secret = false,
  masked = false,
}: {
  label: string;
  value: string;
  secret?: boolean;
  /** Hidden until asked for: long secrets are for copying, not for reading over a shoulder. */
  masked?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  const [shown, setShown] = useState(!masked);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // No clipboard here: show it, so it can be selected by hand.
      setCopied(false);
      setShown(true);
    }
  }
  const button =
    "shrink-0 border-l border-rule bg-paper-raised px-3 text-sm font-medium text-ink-soft transition-colors hover:text-ink";
  return (
    <div className="flex flex-col gap-1.5">
      <span className="text-sm font-medium text-ink">{label}</span>
      <div
        className={`flex items-stretch overflow-hidden rounded-lg ring-1 ${secret ? "ring-attention" : "ring-rule-strong"}`}
      >
        <code className="min-w-0 flex-1 overflow-x-auto bg-paper-sunk px-3 py-2.5 font-mono text-[0.85rem] leading-relaxed break-all whitespace-pre-wrap text-ink">
          {shown ? value : `${value.slice(0, 7)}${"•".repeat(12)}`}
        </code>
        {masked ? (
          <button
            type="button"
            onClick={() => setShown((s) => !s)}
            aria-pressed={shown}
            className={button}
          >
            {shown ? "Hide" : "Show"}
            <span className="sr-only"> {label}</span>
          </button>
        ) : null}
        <button type="button" onClick={copy} className={button}>
          <span aria-live="polite">{copied ? "Copied" : "Copy"}</span>
          <span className="sr-only"> {label}</span>
        </button>
      </div>
    </div>
  );
}
