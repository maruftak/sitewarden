import { useId } from "react";

/** Radio-group switch (detail level, theme, date range). */
export function Segmented<T extends string>({
  label,
  value,
  options,
  onChange,
  visibleLabel = false,
}: {
  label: string;
  value: T;
  options: { id: T; label: string }[];
  onChange: (v: T) => void;
  visibleLabel?: boolean;
}) {
  const name = useId();
  return (
    <fieldset className="flex items-center gap-2">
      <legend className={visibleLabel ? "float-left mr-2 text-sm text-ink-soft" : "sr-only"}>
        {label}
      </legend>
      <div className="flex rounded-lg bg-paper-sunk p-0.5">
        {options.map((o) => (
          <label
            key={o.id}
            className="cursor-pointer rounded-md px-2.5 py-1 text-xs font-medium text-ink-soft has-checked:bg-paper-raised has-checked:text-ink has-checked:shadow-raised has-focus-visible:outline-2 has-focus-visible:outline-focus"
          >
            <input
              type="radio"
              className="sr-only"
              name={name}
              checked={value === o.id}
              onChange={() => onChange(o.id)}
            />
            {o.label}
          </label>
        ))}
      </div>
    </fieldset>
  );
}
