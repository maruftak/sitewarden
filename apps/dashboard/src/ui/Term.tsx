import { useId, useState, type ReactNode } from "react";

/** Inline glossary entry (SPEC §10: no jargon without a one-line explanation). */
export function Term({ children, explain }: { children: ReactNode; explain: string }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <span className="relative inline-block">
      <button
        type="button"
        aria-describedby={open ? id : undefined}
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        onBlur={() => setOpen(false)}
        onKeyDown={(e) => e.key === "Escape" && setOpen(false)}
        className="cursor-help underline decoration-ink-faint decoration-dotted underline-offset-4 hover:decoration-ink"
      >
        {children}
      </button>
      {open ? (
        <span
          id={id}
          role="tooltip"
          className="absolute top-full left-0 z-20 mt-2 w-64 rounded-lg bg-ink px-3 py-2 text-sm leading-snug text-paper shadow-raised"
        >
          {explain}
        </span>
      ) : null}
    </span>
  );
}
