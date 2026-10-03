import type { ReactNode } from "react";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { authClient } from "../lib/auth-client.ts";
import { setCsrfToken } from "../lib/api.ts";
import { useMode, useTheme, type Mode, type Theme } from "../lib/prefs.ts";
import { useSession } from "../lib/session.ts";

function Segmented<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: { id: T; label: string }[];
  onChange: (v: T) => void;
}) {
  return (
    <fieldset className="flex rounded-lg bg-paper-sunk p-0.5">
      <legend className="sr-only">{label}</legend>
      {options.map((o) => (
        <label
          key={o.id}
          className="cursor-pointer rounded-md px-2.5 py-1 text-xs font-medium text-ink-soft has-checked:bg-paper-raised has-checked:text-ink has-checked:shadow-raised has-focus-visible:outline-2 has-focus-visible:outline-focus"
        >
          <input
            type="radio"
            className="sr-only"
            name={label}
            checked={value === o.id}
            onChange={() => onChange(o.id)}
          />
          {o.label}
        </label>
      ))}
    </fieldset>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const session = useSession();
  const [mode, setMode] = useMode();
  const [theme, setTheme] = useTheme();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const params = useParams({ strict: false }) as { orgId?: string };
  const memberships = session.data?.memberships ?? [];

  async function signOut() {
    await authClient.signOut();
    setCsrfToken(null);
    qc.clear();
    await navigate({ to: "/login" });
  }

  return (
    <div className="flex min-h-dvh flex-col">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 focus:rounded-lg focus:bg-ink focus:px-3 focus:py-2 focus:text-paper"
      >
        Skip to content
      </a>
      <header className="border-b border-rule">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center gap-x-4 gap-y-3 px-4 py-3 sm:px-6">
          <Link to="/" className="flex items-center gap-2 font-semibold tracking-tight">
            <img src="/favicon.svg" alt="" className="size-6" />
            <span>SOC Platform</span>
          </Link>
          {memberships.length > 1 && params.orgId ? (
            <label className="flex items-center gap-2 text-sm text-ink-soft">
              <span className="sr-only">Organisation</span>
              <select
                value={params.orgId}
                onChange={(e) => navigate({ to: "/o/$orgId", params: { orgId: e.target.value } })}
                className="min-h-9 rounded-md bg-paper-raised px-2 text-ink ring-1 ring-rule-strong"
              >
                {memberships.map((m) => (
                  <option key={m.orgId} value={m.orgId}>
                    {m.orgName}
                  </option>
                ))}
              </select>
            </label>
          ) : null}
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <Segmented<Mode>
              label="Detail level"
              value={mode}
              onChange={setMode}
              options={[
                { id: "simple", label: "Simple" },
                { id: "expert", label: "Expert" },
              ]}
            />
            <Segmented<Theme>
              label="Theme"
              value={theme}
              onChange={setTheme}
              options={[
                { id: "system", label: "Auto" },
                { id: "light", label: "Light" },
                { id: "dark", label: "Dark" },
              ]}
            />
            {session.data ? (
              <button
                type="button"
                onClick={signOut}
                className="rounded-md px-2 py-1 text-sm text-ink-soft hover:text-ink"
              >
                Sign out
              </button>
            ) : null}
          </div>
        </div>
      </header>
      <main id="main" className="mx-auto w-full max-w-5xl flex-1 px-4 py-8 sm:px-6 sm:py-12">
        {children}
      </main>
    </div>
  );
}

/** Centred column for sign-in and setup flows. */
export function Narrow({ children }: { children: ReactNode }) {
  return <div className="animate-rise mx-auto flex w-full max-w-md flex-col gap-8">{children}</div>;
}
