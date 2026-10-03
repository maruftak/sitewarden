import type { ButtonHTMLAttributes, ReactNode } from "react";

type Variant = "primary" | "secondary" | "danger" | "quiet";

const VARIANTS: Record<Variant, string> = {
  primary:
    "bg-ink text-paper shadow-raised hover:bg-ink/90 active:translate-y-px disabled:bg-paper-sunk disabled:text-ink-faint disabled:shadow-none disabled:ring-1 disabled:ring-rule",
  secondary:
    "bg-paper-raised text-ink ring-1 ring-rule-strong hover:ring-ink-faint active:translate-y-px",
  danger:
    "bg-paper-raised text-alert ring-1 ring-alert/40 hover:bg-alert-wash active:translate-y-px",
  quiet: "text-ink-soft hover:text-ink hover:bg-paper-sunk",
};

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  busy?: boolean;
  children: ReactNode;
}

export function Button({
  variant = "primary",
  busy = false,
  disabled,
  className = "",
  children,
  ...rest
}: ButtonProps) {
  return (
    <button
      {...rest}
      disabled={disabled || busy}
      aria-busy={busy || undefined}
      className={`inline-flex min-h-11 items-center justify-center gap-2 rounded-lg px-4 text-[0.95rem] font-medium transition-[background-color,box-shadow,transform,color] duration-150 disabled:cursor-not-allowed ${VARIANTS[variant]} ${className}`}
    >
      {busy ? <Spinner /> : null}
      {children}
    </button>
  );
}

export function Spinner() {
  return (
    <span
      aria-hidden
      className="size-4 animate-spin rounded-full border-2 border-current border-r-transparent"
    />
  );
}
