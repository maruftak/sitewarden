import { useEffect, useSyncExternalStore } from "react";

/**
 * Per-viewer conveniences only (Simple/Expert, theme). One shared store so
 * every component sees a change at once. Storage may be unavailable (private
 * mode), so every access is guarded and falls back to a default.
 */
function read(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function write(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Preference simply isn't remembered.
  }
}

function createPref<T extends string>(key: string, allowed: readonly T[], fallback: T) {
  const stored = read(key);
  let value: T = allowed.includes(stored as T) ? (stored as T) : fallback;
  const listeners = new Set<() => void>();
  const subscribe = (fn: () => void) => {
    listeners.add(fn);
    return () => listeners.delete(fn);
  };
  const set = (next: T) => {
    if (next === value) return;
    value = next;
    write(key, next);
    for (const fn of listeners) fn();
  };
  return function usePref(): [T, (v: T) => void] {
    const current = useSyncExternalStore(subscribe, () => value);
    return [current, set];
  };
}

export type Mode = "simple" | "expert";
export type Theme = "system" | "light" | "dark";

export const useMode = createPref<Mode>("soc.mode", ["simple", "expert"], "simple");
const useThemePref = createPref<Theme>("soc.theme", ["system", "light", "dark"], "system");

export function useTheme(): [Theme, (t: Theme) => void] {
  const [theme, setTheme] = useThemePref();
  useEffect(() => {
    const root = document.documentElement;
    if (theme === "system") root.removeAttribute("data-theme");
    else root.setAttribute("data-theme", theme);
  }, [theme]);
  return [theme, setTheme];
}
