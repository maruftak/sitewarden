import type { BotClass } from "../bots.ts";

export type RuleKind = "signature" | "threshold" | "sequence" | "anomaly" | "modifier";
export type Severity = "low" | "medium" | "high" | "critical";
export type Stage = "recon" | "attempt" | "access";

/** One server-side event as the detection engine sees it (no snippet data: SPEC §6). */
export interface DetectionEvent {
  ts: number;
  source: "edge" | "sdk";
  type: string;
  ip: string;
  country?: string;
  asn?: number;
  ua?: string;
  method?: string;
  path?: string;
  /** Already redacted at the source. */
  query?: string;
  status?: number;
  identifierHash?: string;
  identifierHint?: string;
  reason?: string;
  bot: BotClass;
  /** Datacenter / hosting network. */
  hosting: boolean;
  tor: boolean;
  /** Requests folded into this event (edge pre-aggregation). */
  count: number;
}

export interface RuleMeta {
  id: string;
  name: string;
  kind: RuleKind;
  severity: Severity;
  stage: Stage;
  mitre: readonly string[];
  owasp: readonly string[];
  explain: { simple: string; expert: string };
  fixes: readonly string[];
  /**
   * Tunable numbers (rule_overrides.params). autoBlockHours > 0 opts the rule
   * into auto-blocking its source for that long (SPEC §11).
   */
  params: Readonly<Record<string, number>>;
}

export interface Match {
  ruleId: string;
  severity: Severity;
  /** Who the incident is about: an IP, or "site" for site-wide patterns. */
  attackerKey: string;
  /** The request may have succeeded (SPEC §9: attempt vs possible success). */
  possibleSuccess: boolean;
  /** Numbers for the explanation templates. */
  facts: Record<string, string | number>;
}

export interface RuleSetting {
  enabled: boolean;
  params: Record<string, number>;
}
export type RuleSettings = ReadonlyMap<string, RuleSetting>;
