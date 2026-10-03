import { createRootRoute, createRoute, createRouter, Outlet } from "@tanstack/react-router";
import { RequireSession } from "./ui/Guards.tsx";
import { Shell } from "./ui/Shell.tsx";
import { AuditPage } from "./routes/audit.tsx";
import { HomePage } from "./routes/home.tsx";
import { LoginPage } from "./routes/login.tsx";
import { MfaPage } from "./routes/mfa.tsx";
import { PasskeyPromptPage } from "./routes/passkey-prompt.tsx";
import { RecoverNewFactorPage } from "./routes/recover.tsx";
import { SecuritySetupPage } from "./routes/security.tsx";
import { NewSitePage } from "./routes/site-new.tsx";
import { SiteDetailPage } from "./routes/site-detail.tsx";
import { SitesPage } from "./routes/sites.tsx";

const root = createRootRoute({
  component: () => (
    <Shell>
      <Outlet />
    </Shell>
  ),
  notFoundComponent: () => (
    <p className="text-ink-soft">This page doesn't exist. Check the address and try again.</p>
  ),
});

const guarded = (Component: () => React.ReactNode) => () => (
  <RequireSession>
    <Component />
  </RequireSession>
);

const routes = [
  createRoute({ getParentRoute: () => root, path: "/login", component: LoginPage }),
  createRoute({ getParentRoute: () => root, path: "/mfa", component: MfaPage }),
  createRoute({
    getParentRoute: () => root,
    path: "/welcome/passkey",
    component: PasskeyPromptPage,
  }),
  createRoute({
    getParentRoute: () => root,
    path: "/recover/new-factor",
    component: RecoverNewFactorPage,
  }),
  createRoute({
    getParentRoute: () => root,
    path: "/setup/security",
    component: SecuritySetupPage,
  }),
  createRoute({ getParentRoute: () => root, path: "/", component: guarded(HomePage) }),
  createRoute({ getParentRoute: () => root, path: "/o/$orgId", component: guarded(SitesPage) }),
  createRoute({
    getParentRoute: () => root,
    path: "/o/$orgId/sites/new",
    component: guarded(NewSitePage),
  }),
  createRoute({
    getParentRoute: () => root,
    path: "/o/$orgId/sites/$siteId",
    component: guarded(SiteDetailPage),
  }),
  createRoute({
    getParentRoute: () => root,
    path: "/o/$orgId/audit",
    component: guarded(AuditPage),
  }),
];

export const router = createRouter({
  routeTree: root.addChildren(routes),
  defaultPreload: "intent",
});

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
