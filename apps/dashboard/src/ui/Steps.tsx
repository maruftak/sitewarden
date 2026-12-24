import type { ReactNode } from "react";

/** Numbered instructions, one thing to do per step. */
export function Steps({ children }: { children: ReactNode }) {
  return <ol className="flex flex-col gap-7 [counter-reset:step]">{children}</ol>;
}

export function Step({ title, children }: { title: string; children: ReactNode }) {
  return (
    <li className="grid grid-cols-[1.75rem_minmax(0,1fr)] gap-x-3 gap-y-3 [counter-increment:step] before:row-span-2 before:flex before:size-7 before:items-center before:justify-center before:rounded-full before:bg-ink before:text-sm before:font-semibold before:text-paper before:content-[counter(step)]">
      <h3 className="self-center font-semibold">{title}</h3>
      <div className="col-start-2 flex flex-col gap-3 text-sm text-ink-soft">{children}</div>
    </li>
  );
}
