/**
 * Incidents and risk (SPEC §9.4): one incident per attacker and site, every
 * technique in kill-chain order, a 0-100 risk score, and a title and
 * summaries generated from the rules' own explanations. Output is plain text;
 * it is rendered as text everywhere (SPEC §12).
 */
import { RULE_BY_ID } from "./rules/catalogue.ts";
import type { Severity, Stage } from "./rules/types.ts";

const BASE: Record<Severity, number> = { low: 15, medium: 35, high: 60, critical: 80 };
const STAGE_ORDER: Record<Stage, number> = { recon: 0, attempt: 1, access: 2 };
const SEVERITY_ORDER: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

export const INCIDENT_IDLE_MS = 30 * 60_000;
export const REPUTATION_MALICIOUS = 70;

export interface IncidentSnapshot {
  attackerKey: string;
  /** Rule id -> how many times it matched. */
  rules: Record<string, number>;
  /** Highest severity seen per rule (some rules escalate, e.g. WEB-007 on a 200). */
  severities: Record<string, Severity>;
  /** Latest template facts per rule. */
  facts: Record<string, Record<string, string | number>>;
  eventCount: number;
  accounts: number;
  ips: number;
  possibleSuccess: boolean;
  targetsLoginOrAdmin: boolean;
  ip?: string;
  country?: string;
  asn?: number;
  hosting: boolean;
  tor: boolean;
  /** Platform-wide reputation (INT-001) and how many other sites this source hit. */
  reputation?: number;
  otherSites?: number;
}

export function severityForScore(score: number): Severity {
  if (score >= 75) return "critical";
  if (score >= 50) return "high";
  if (score >= 25) return "medium";
  return "low";
}

export function riskScore(s: IncidentSnapshot): number {
  const base = Math.max(0, ...Object.values(s.severities).map((v) => BASE[v]));
  let score = base;
  if (s.possibleSuccess) score += 30;
  if ((s.reputation ?? 0) >= REPUTATION_MALICIOUS) score += 15;
  if (s.tor || s.hosting) score += 10;
  if (s.targetsLoginOrAdmin) score += 10;
  if ((s.otherSites ?? 0) >= 2) score += 10;
  return Math.min(100, Math.max(0, score));
}

/** Techniques in kill-chain order: reconnaissance, then attempts, then possible access. */
export function techniquesInOrder(ruleIds: readonly string[]): string[] {
  return [...new Set(ruleIds)].sort((a, b) => {
    const sa = STAGE_ORDER[RULE_BY_ID.get(a)?.stage ?? "attempt"];
    const sb = STAGE_ORDER[RULE_BY_ID.get(b)?.stage ?? "attempt"];
    return sa - sb || a.localeCompare(b);
  });
}

/** Replaces {{name}} with facts; unknown names become "unknown". Text only. */
export function fill(template: string, facts: Record<string, string | number>): string {
  return template.replace(/\{\{(\w+)\}\}/g, (_, k: string) => String(facts[k] ?? "unknown"));
}

let regionNames: Intl.DisplayNames | null | undefined;
function countryName(code: string | undefined): string {
  if (!code) return "";
  try {
    regionNames ??= new Intl.DisplayNames(["en"], { type: "region" });
    return regionNames.of(code) ?? code;
  } catch {
    regionNames = null;
    return code;
  }
}

export function networkLabel(s: Pick<IncidentSnapshot, "tor" | "hosting" | "asn">): string {
  if (s.tor) return "Tor exit node";
  if (s.hosting) return "hosting provider";
  return s.asn ? `AS${s.asn}` : "unknown network";
}

const bySeverity = (s: IncidentSnapshot, a: string, b: string) =>
  SEVERITY_ORDER[s.severities[b] ?? "low"] - SEVERITY_ORDER[s.severities[a] ?? "low"];
const byStage = (a: string, b: string) =>
  STAGE_ORDER[RULE_BY_ID.get(b)?.stage ?? "attempt"] -
  STAGE_ORDER[RULE_BY_ID.get(a)?.stage ?? "attempt"];

/** The rule that best describes the incident: most severe, then furthest along the kill chain. */
export function primaryRule(s: IncidentSnapshot): string {
  return (
    Object.keys(s.rules).sort(
      (a, b) => bySeverity(s, a, b) || byStage(a, b) || a.localeCompare(b),
    )[0] ?? ""
  );
}

const MAX_ACTIONS = 5;

/**
 * What to do, most urgent first: the steps for what the title names, then for
 * anything else that may have got in, then for what was only tried.
 */
function actionsFor(s: IncidentSnapshot, primary: string): string[] {
  const rules = Object.keys(s.rules)
    .filter((id) => id !== primary)
    .sort((a, b) => byStage(a, b) || bySeverity(s, a, b) || a.localeCompare(b));
  const out: string[] = [];
  for (const step of [primary, ...rules].flatMap((id) => RULE_BY_ID.get(id)?.fixes ?? [])) {
    // "Turn on two-factor" and "Turn on two-factor for all admins" are one job.
    if (!out.some((x) => x.startsWith(step) || step.startsWith(x))) out.push(step);
  }
  return out.slice(0, MAX_ACTIONS);
}

export interface IncidentText {
  title: string;
  summarySimple: string;
  summaryExpert: string;
  actions: string[];
  techniques: string[];
  riskScore: number;
  severity: Severity;
}

const plural = (n: number, one: string, many = `${one}s`) =>
  `${n.toLocaleString("en-GB")} ${n === 1 ? one : many}`;

export function describeIncident(s: IncidentSnapshot): IncidentText {
  const techniques = techniquesInOrder(Object.keys(s.rules));
  const primary = primaryRule(s);
  const meta = RULE_BY_ID.get(primary);
  const name = meta?.name ?? primary;
  const attempts = plural(s.eventCount, "attempt");
  let title: string;
  if (s.attackerKey === "site") {
    title = `${name} — ${attempts} from ${plural(s.ips, "address", "addresses")}`;
  } else {
    const where = [networkLabel(s), countryName(s.country)].filter(Boolean).join(", ");
    const who = s.ip ?? s.attackerKey.replace(/^account:/, "one account, ");
    title = `${name} from ${who}${s.ip ? ` (${where})` : ""} — ${attempts}${s.accounts > 1 ? ` on ${plural(s.accounts, "account")}` : ""}`;
  }

  const others = techniques.filter((t) => t !== primary).map((t) => RULE_BY_ID.get(t)?.name ?? t);
  const simple = [
    meta?.explain.simple ?? "",
    s.possibleSuccess ? "It may have worked, so act on this now." : "",
    others.length ? `Also seen from the same source: ${others.join(", ").toLowerCase()}.` : "",
    (s.otherSites ?? 0) >= 2
      ? `This source attacked ${s.otherSites} other websites this week.`
      : "",
  ]
    .filter(Boolean)
    .join(" ");

  const expert = techniques
    .map((t) => {
      const m = RULE_BY_ID.get(t);
      return m ? `${t}: ${fill(m.explain.expert, s.facts[t] ?? {})}` : t;
    })
    .join(" ");

  const score = riskScore(s);
  return {
    title: title.slice(0, 200),
    summarySimple: simple,
    summaryExpert: expert.slice(0, 2000),
    actions: actionsFor(s, primary),
    techniques,
    riskScore: score,
    severity: severityForScore(score),
  };
}
