import { createRootRoute, createRoute, createRouter, Outlet } from "@tanstack/react-router";
import { RequireSession } from "./ui/Guards.tsx";
import { Shell } from "./ui/Shell.tsx";
import { AccountPage } from "./routes/account.tsx";
import { AdminUsagePage } from "./routes/admin-usage.tsx";
import { AuditPage } from "./routes/audit.tsx";
import { HomePage } from "./routes/home.tsx";
import { InvitePage } from "./routes/invite.tsx";
import { LoginPage } from "./routes/login.tsx";
import { MfaPage } from "./routes/mfa.tsx";
import { PasskeyPromptPage } from "./routes/passkey-prompt.tsx";
import { RecoverNewFactorPage } from "./routes/recover.tsx";
import { SecuritySetupPage } from "./routes/security.tsx";
import { ReportsPage } from "./routes/reports.tsx";
import { SettingsPage } from "./routes/settings.tsx";
import { SiteScanPage } from "./routes/site-scan.tsx";
import { SiteUptimePage } from "./routes/site-uptime.tsx";
import { NewSitePage } from "./routes/site-new.tsx";
import { AttackerPage } from "./routes/attacker.tsx";
import { IncidentDetailPage } from "./routes/incident-detail.tsx";
import { OrgIncidentsPage, SiteIncidentsPage } from "./routes/incidents.tsx";
import { SiteBotsPage } from "./routes/site-bots.tsx";
import { SiteLoginsPage } from "./routes/site-logins.tsx";
import { SiteProtectionPage } from "./routes/site-protection.tsx";
import { SiteConnectPage } from "./routes/site-connect.tsx";
import { SiteLayout } from "./routes/site-layout.tsx";
import { SiteLivePage } from "./routes/site-live.tsx";
import { SiteOverviewPage } from "./routes/site-overview.tsx";
import { SiteSettingsPage } from "./routes/site-settings.tsx";
import { SiteVisitorsPage } from "./routes/site-visitors.tsx";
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

const siteRoute = createRoute({
  getParentRoute: () => root,
  path: "/o/$orgId/sites/$siteId",
  component: guarded(SiteLayout),
});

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
  createRoute({ getParentRoute: () => root, path: "/invite/$token", component: InvitePage }),
  createRoute({ getParentRoute: () => root, path: "/o/$orgId", component: guarded(SitesPage) }),
  createRoute({
    getParentRoute: () => root,
    path: "/o/$orgId/sites/new",
    component: guarded(NewSitePage),
  }),
  siteRoute.addChildren(
    (
      [
        ["/", SiteOverviewPage],
        ["incidents", SiteIncidentsPage],
        ["incidents/$incidentId", IncidentDetailPage],
        ["live", SiteLivePage],
        ["visitors", SiteVisitorsPage],
        ["bots", SiteBotsPage],
        ["logins", SiteLoginsPage],
        ["uptime", SiteUptimePage],
        ["scan", SiteScanPage],
        ["protection", SiteProtectionPage],
        ["connect", SiteConnectPage],
        ["settings", SiteSettingsPage],
      ] as const
    ).map(([path, component]) => createRoute({ getParentRoute: () => siteRoute, path, component })),
  ),
  createRoute({
    getParentRoute: () => root,
    path: "/o/$orgId/audit",
    component: guarded(AuditPage),
  }),
  createRoute({
    getParentRoute: () => root,
    path: "/o/$orgId/settings",
    component: guarded(SettingsPage),
  }),
  createRoute({
    getParentRoute: () => root,
    path: "/o/$orgId/reports",
    component: guarded(ReportsPage),
  }),
  createRoute({ getParentRoute: () => root, path: "/account", component: guarded(AccountPage) }),
  createRoute({
    getParentRoute: () => root,
    path: "/admin/usage",
    component: guarded(AdminUsagePage),
  }),
  createRoute({
    getParentRoute: () => root,
    path: "/o/$orgId/incidents",
    component: guarded(OrgIncidentsPage),
  }),
  createRoute({
    getParentRoute: () => root,
    path: "/o/$orgId/attackers/$ip",
    component: guarded(AttackerPage),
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
