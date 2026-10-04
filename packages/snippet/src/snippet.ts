/**
 * Browser snippet (SPEC §6 Method 1). Cookieless: no cookies, no storage, no
 * fingerprinting. One beacon per page view, including single-page-app
 * navigations. Every path is wrapped so it can never break the host page.
 */
declare const __INGEST_URL__: string;

export interface SnippetWindow {
  document: Document;
  location: Location;
  navigator: Navigator;
  screen: Screen;
  history: History;
  addEventListener: Window["addEventListener"];
  fetch?: typeof fetch;
}

export function payload(w: SnippetWindow, key: string): Record<string, unknown> {
  const nav = w.navigator;
  let tz: string | undefined;
  try {
    tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  } catch {
    tz = undefined;
  }
  return {
    k: key,
    p: w.location.pathname + w.location.search,
    r: w.document.referrer || undefined,
    sw: w.screen.width,
    sh: w.screen.height,
    l: nav.language,
    tz,
    wd: nav.webdriver === true,
    pl: nav.plugins ? nav.plugins.length : 0,
  };
}

export function send(w: SnippetWindow, endpoint: string, key: string): void {
  try {
    const body = JSON.stringify(payload(w, key));
    // text/plain keeps this a "simple" request: no CORS preflight.
    const sent = w.navigator.sendBeacon?.(endpoint, new Blob([body], { type: "text/plain" }));
    if (!sent && w.fetch)
      void w
        .fetch(endpoint, { method: "POST", body, keepalive: true, mode: "no-cors" })
        .catch(() => undefined);
  } catch {
    // Never let monitoring break the page.
  }
}

/** Reads data-site / data-endpoint from the script tag and starts tracking. */
export function start(w: SnippetWindow, script: HTMLOrSVGScriptElement | null): boolean {
  try {
    const key = script?.getAttribute("data-site");
    const endpoint =
      script?.getAttribute("data-endpoint") ||
      (typeof __INGEST_URL__ === "string" ? __INGEST_URL__ : "");
    if (!key || !endpoint) return false;
    let last = "";
    const view = () => {
      const here = w.location.pathname + w.location.search;
      if (here === last) return;
      last = here;
      send(w, endpoint, key);
    };
    const push = w.history.pushState;
    w.history.pushState = function (...args: Parameters<History["pushState"]>) {
      push.apply(this, args);
      view();
    };
    w.addEventListener("popstate", view);
    view();
    return true;
  } catch {
    return false;
  }
}
