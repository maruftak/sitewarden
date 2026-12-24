import type { BotClass } from "../bots.ts";

export type RuleKind = "signature" | "threshold" | "sequence" | "anomaly" | "modifier";
export type Severity = "low" | "medium" | "high" | "critical";
export type Stage = "recon" | "attempt" | "access";

/** Which server-side connector saw it. Snippet data never reaches detection. */
export type EventSource = "edge" | "sdk" | "wordpress" | "logs";

/** One server-side event as the detection engine sees it (no snippet data: SPEC §6). */
export interface DetectionEvent {
  ts: number;
  source: EventSource;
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
  /** Time the folded requests were spread over, from ts onwards. */
  spanMs?: number;
  /** The response's media type, when the connector knows it. */
  contentType?: string;
  /** The connector was told this is one of the site's login pages. */
  loginPage?: boolean;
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
  /** Threshold rules: how many attempts it took, this one included. */
  attempts?: number;
  /**
   * Set when a 200 answer is the only evidence that it worked: the severity
   * to use instead on sites that answer 200 to every address.
   */
  statusOnly?: Severity;
}

/**
 * An attack that goes on after its rule has fired. No new alert, but the
 * incident keeps count: "14 attempts", not "1".
 */
export type Ongoing = Pick<Match, "ruleId" | "attackerKey" | "facts">;

export interface RuleSetting {
  enabled: boolean;
  params: Record<string, number>;
}
export type RuleSettings = ReadonlyMap<string, RuleSetting>;
