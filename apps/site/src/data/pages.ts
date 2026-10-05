/**
 * Every page with its title and section, for social preview images and the
 * content checks. Dynamic pages come from site.ts; the rest are listed here.
 */
import {
  COMPARISONS,
  DOCS,
  FEATURES,
  GUIDES,
  INTEGRATIONS,
  LEARN,
  POSTS,
  PRODUCT,
  TOOLS,
  USE_CASES,
} from "./site";

export interface PageRef {
  path: string;
  title: string;
  section: string;
}

const STATIC: PageRef[] = [
  { path: "/index", title: "Is my website OK right now?", section: PRODUCT },
  { path: "/pricing", title: "Free. Really.", section: "Pricing" },
  { path: "/security", title: "How we protect your data", section: "Trust" },
  { path: "/disclosure", title: "Responsible disclosure", section: "Trust" },
  { path: "/about", title: "Security monitoring without a security team", section: "About" },
  { path: "/status", title: "Service status", section: "Status" },
  { path: "/privacy", title: "Privacy policy", section: "Legal" },
  { path: "/terms", title: "Terms of service", section: "Legal" },
  { path: "/dpa", title: "Data Processing Agreement", section: "Legal" },
  { path: "/aup", title: "Acceptable use policy", section: "Legal" },
  { path: "/cookies", title: "Cookie policy", section: "Legal" },
  { path: "/subprocessors", title: "Sub-processors", section: "Legal" },
  { path: "/docs", title: "Connect your website", section: "Docs" },
  { path: "/blog", title: "Small-site security notes", section: "Blog" },
  { path: "/learn/glossary", title: "Security words, in plain English", section: "Learn" },
];

export const ALL_PAGES: PageRef[] = [
  ...STATIC,
  ...FEATURES.map((p) => ({ path: `/features/${p.slug}`, title: p.h1, section: "Feature" })),
  ...INTEGRATIONS.map((p) => ({
    path: `/integrations/${p.slug}`,
    title: `${p.name} security monitoring`,
    section: "Integration",
  })),
  ...USE_CASES.map((p) => ({ path: `/for/${p.slug}`, title: p.h1, section: "Use case" })),
  ...COMPARISONS.map((p) => ({ path: `/compare/${p.slug}`, title: p.h1, section: "Compare" })),
  ...TOOLS.map((p) => ({ path: `/tools/${p.slug}`, title: p.name, section: "Free tool" })),
  ...LEARN.map((p) => ({ path: `/learn/${p.slug}`, title: p.h1, section: "Learn" })),
  ...GUIDES.map((p) => ({ path: `/guides/${p.slug}`, title: p.h1, section: "Fix guide" })),
  ...DOCS.map((p) => ({ path: `/docs/${p.slug}`, title: p.h1, section: "Docs" })),
  ...POSTS.map((p) => ({ path: `/blog/${p.slug}`, title: p.title, section: "Blog" })),
];
