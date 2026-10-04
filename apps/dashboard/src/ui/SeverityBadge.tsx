import { SEVERITY_LABEL, type Severity } from "../lib/security.ts";

/** Status colours are reserved for severity, and always come with the word (SPEC §10). */
const CLS: Record<Severity, string> = {
  low: "bg-paper-sunk text-ink ring-rule-strong",
  medium: "bg-attention-wash text-ink ring-attention/50",
  high: "bg-alert-wash text-ink ring-alert/40",
  critical: "bg-alert text-paper ring-alert",
};

export function SeverityBadge({ severity, score }: { severity: Severity; score?: number }) {
  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1 rounded-full px-2 py-0.5 text-xs font-semibold ring-1 ${CLS[severity]}`}
    >
      {SEVERITY_LABEL[severity]}
      {score !== undefined ? <span className="font-mono font-normal">{score}</span> : null}
    </span>
  );
}
