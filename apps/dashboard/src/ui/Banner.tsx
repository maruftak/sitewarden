import type { ReactNode } from "react";

export type Tone = "ok" | "attention" | "alert" | "info";

const TONES: Record<Tone, { box: string; dot: string; label: string }> = {
  ok: { box: "bg-ok-wash text-ink", dot: "bg-ok", label: "Good" },
  attention: { box: "bg-attention-wash text-ink", dot: "bg-attention", label: "Needs attention" },
  alert: { box: "bg-alert-wash text-ink", dot: "bg-alert", label: "Problem" },
  info: { box: "bg-paper-sunk text-ink", dot: "bg-ink-faint", label: "Note" },
};

/** Status banner. Colour is paired with a text label so meaning never relies on colour alone. */
export function Banner({
  tone,
  title,
  children,
}: {
  tone: Tone;
  title: string;
  children?: ReactNode;
}) {
  const t = TONES[tone];
  return (
    <div
      role={tone === "alert" ? "alert" : "status"}
      className={`flex gap-3 rounded-xl px-4 py-3.5 ${t.box}`}
    >
      <span aria-hidden className={`mt-1.5 size-2.5 shrink-0 rounded-full ${t.dot}`} />
      <div className="flex flex-col gap-0.5">
        <p className="font-medium">
          <span className="sr-only">{t.label}: </span>
          {title}
        </p>
        {children ? <div className="text-sm text-ink-soft">{children}</div> : null}
      </div>
    </div>
  );
}
