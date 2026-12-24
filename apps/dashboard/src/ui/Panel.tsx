import type { ReactNode } from "react";

export function Panel({ children, className = "" }: { children: ReactNode; className?: string }) {
  return (
    <section
      className={`rounded-2xl bg-paper-raised p-5 shadow-raised ring-1 ring-rule sm:p-6 ${className}`}
    >
      {children}
    </section>
  );
}

/** Empty states teach: what appears here, and how to get it (SPEC §10). */
export function EmptyState({
  title,
  children,
  action,
}: {
  title: string;
  children: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-start gap-3 rounded-2xl border border-dashed border-rule-strong px-5 py-8 sm:px-8">
      <h3 className="text-lg font-semibold">{title}</h3>
      <div className="max-w-prose text-ink-soft">{children}</div>
      {action}
    </div>
  );
}

export function PageTitle({
  eyebrow,
  title,
  children,
}: {
  eyebrow?: string;
  title: string;
  children?: ReactNode;
}) {
  return (
    <header className="flex flex-col gap-2">
      {eyebrow ? (
        <p className="font-mono text-xs tracking-[0.14em] text-ink-faint uppercase">{eyebrow}</p>
      ) : null}
      <h1 className="text-display font-semibold wrap-anywhere">{title}</h1>
      {children ? <div className="max-w-prose text-lg text-ink-soft">{children}</div> : null}
    </header>
  );
}
