/**
 * Stateful rules (SPEC §9.3): thresholds over sliding windows, sequences and
 * the hourly traffic anomaly. One detector per site, living in that site's
 * Durable Object. Windows are in memory and bounded; login history for
 * AUTH-005/006 is persisted through the History interface.
 */
import { isVisitorAddress } from "@soc/shared";
import { countryDistanceKm } from "../data/geo.ts";
import { RULE_BY_ID } from "./catalogue.ts";
import { adminPath, isLoginAttempt } from "./signatures.ts";
import type { DetectionEvent, Match, Ongoing, RuleSettings, Severity } from "./types.ts";

interface Entry {
  ts: number;
  n: number;
  /** Value counted for "distinct" conditions (account hash, admin path...). */
  d?: string;
  ip?: string;
}

export interface LoginHistory {
  /** Country -> last seen (ms). */
  countries: Record<string, number>;
  last?: { country: string; ts: number };
}

export interface History {
  get(identifierHash: string): Promise<LoginHistory | undefined>;
  set(identifierHash: string, history: LoginHistory): Promise<void>;
}

/**
 * Batches from different connectors arrive out of step (the edge connector
 * folds routine traffic for minutes), so windows keep entries this much
 * longer and count only what falls inside the window that ends at the event.
 */
const LATE_MS = 5 * 60_000;
const MAX_ENTRIES_PER_KEY = 2_000;
const MAX_KEYS = 20_000;
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const SCRAPER_CLASSES = new Set([
  "automation",
  "seo_tool",
  "ai_crawler",
  "search_engine_claimed",
  "fake_bot",
]);

const minutes = (ms: number) =>
  ms >= HOUR ? `${Math.round(ms / HOUR)} hours` : `${Math.round(ms / 60_000)} minutes`;

/** Sliding windows keyed by rule and group, bounded in entries and keys. */
export class WindowStore {
  private windows = new Map<string, Entry[]>();

  /** Adds an entry and returns everything in the window that ends with it. */
  add(key: string, entry: Entry, windowMs: number): Entry[] {
    const all = this.windows.get(key) ?? [];
    all.push(entry);
    const newest = all.reduce((t, x) => Math.max(t, x.ts), 0);
    const list = all.filter((x) => newest - x.ts < windowMs + LATE_MS);
    if (list.length > MAX_ENTRIES_PER_KEY) list.splice(0, list.length - MAX_ENTRIES_PER_KEY);
    this.windows.delete(key);
    this.windows.set(key, list);
    if (this.windows.size > MAX_KEYS) {
      const oldest = this.windows.keys().next().value;
      if (oldest !== undefined) this.windows.delete(oldest);
    }
    return list.filter((x) => x.ts <= entry.ts && entry.ts - x.ts < windowMs);
  }

  peek(key: string, now: number, windowMs: number): Entry[] {
    return (this.windows.get(key) ?? []).filter((x) => x.ts <= now && now - x.ts < windowMs);
  }

  get size(): number {
    return this.windows.size;
  }
}

const sum = (list: Entry[]) => list.reduce((n, x) => n + x.n, 0);
const distinct = (list: Entry[], f: (x: Entry) => string | undefined) =>
  new Set(list.map(f).filter((v): v is string => Boolean(v))).size;

interface Threshold {
  id: string;
  /** Counts what one address does, so it needs an address that stands for one visitor. */
  perVisitor?: boolean;
  applies(e: DetectionEvent): boolean;
  key(e: DetectionEvent): string | null;
  entry(e: DetectionEvent, windowMs: number): Omit<Entry, "ts">;
  fires(list: Entry[], p: Readonly<Record<string, number>>): boolean;
  attacker(e: DetectionEvent, list: Entry[]): string;
  facts(
    e: DetectionEvent,
    list: Entry[],
    p: Readonly<Record<string, number>>,
  ): Record<string, string | number>;
  possibleSuccess?: boolean;
}

/**
 * How many of an event's folded requests fall inside one window. The edge
 * connector sends "6 requests over 4 minutes" as one event; counting all six
 * at once would make an ordinary visit look like a flood.
 */
export function requestsInWindow(e: DetectionEvent, windowMs: number): number {
  const span = e.spanMs ?? 0;
  return span <= windowMs ? e.count : Math.max(1, Math.ceil((e.count * windowMs) / span));
}

const failure = (e: DetectionEvent) => e.type === "auth.login.failure";
const request = (e: DetectionEvent) => e.type === "request";
const account = (e: DetectionEvent) => e.identifierHint ?? "an account";

const THRESHOLDS: readonly Threshold[] = [
  {
    id: "AUTH-001",
    applies: (e) => failure(e) && Boolean(e.identifierHash),
    key: (e) => e.identifierHash ?? null,
    entry: (e) => ({ n: 1, ip: e.ip }),
    fires: (l, p) => sum(l) >= (p.count ?? 10),
    attacker: (e, l) =>
      distinct(l, (x) => x.ip) === 1 ? e.ip : `account:${(e.identifierHash ?? "").slice(0, 16)}`,
    facts: (e, l, p) => ({
      count: sum(l),
      account: account(e),
      ips: distinct(l, (x) => x.ip),
      window: minutes((p.windowMinutes ?? 10) * 60_000),
    }),
  },
  {
    id: "AUTH-002",
    applies: failure,
    perVisitor: true,
    key: (e) => e.ip,
    entry: (e) => ({ n: 1, d: e.identifierHash ?? e.identifierHint ?? "" }),
    fires: (l, p) => sum(l) >= (p.count ?? 20) && distinct(l, (x) => x.d) >= (p.distinct ?? 10),
    attacker: (e) => e.ip,
    facts: (e, l, p) => ({
      count: sum(l),
      distinct: distinct(l, (x) => x.d),
      ip: e.ip,
      network: e.tor
        ? "Tor exit node"
        : e.hosting
          ? "hosting provider"
          : e.asn
            ? `AS${e.asn}`
            : "unknown network",
      window: minutes((p.windowMinutes ?? 10) * 60_000),
    }),
  },
  {
    id: "AUTH-003",
    applies: (e) => failure(e) && Boolean(e.identifierHash),
    key: () => "site",
    entry: (e) => ({ n: 1, d: e.identifierHash, ip: e.ip }),
    fires: (l, p) => {
      const accounts = distinct(l, (x) => x.d);
      return (
        accounts >= (p.distinct ?? 30) &&
        distinct(l, (x) => x.ip) >= (p.distinctIps ?? 5) &&
        sum(l) / Math.max(1, accounts) <= (p.maxPerAccount ?? 3)
      );
    },
    attacker: () => "site",
    facts: (_e, l, p) => {
      const accounts = distinct(l, (x) => x.d);
      return {
        distinct: accounts,
        ips: distinct(l, (x) => x.ip),
        perAccount: Math.round((sum(l) / Math.max(1, accounts)) * 10) / 10,
        window: minutes((p.windowMinutes ?? 30) * 60_000),
      };
    },
  },
  {
    id: "AUTH-008",
    applies: (e) => e.type === "auth.mfa.failure" && Boolean(e.identifierHash),
    key: (e) => e.identifierHash ?? null,
    entry: () => ({ n: 1 }),
    fires: (l, p) => sum(l) >= (p.count ?? 5),
    attacker: (e) => e.ip,
    facts: (e, l, p) => ({
      count: sum(l),
      account: account(e),
      window: minutes((p.windowMinutes ?? 10) * 60_000),
    }),
  },
  {
    // Needs no login events: works from traffic alone (edge connector, logs).
    id: "AUTH-010",
    applies: isLoginAttempt,
    perVisitor: true,
    key: (e) => e.ip,
    entry: (e, w) => ({ n: requestsInWindow(e, w) }),
    fires: (l, p) => sum(l) >= (p.count ?? 20),
    attacker: (e) => e.ip,
    facts: (e, l, p) => ({
      count: sum(l),
      path: e.path ?? "/",
      ip: e.ip,
      window: minutes((p.windowMinutes ?? 10) * 60_000),
    }),
  },
  {
    id: "WEB-008",
    applies: (e) => request(e) && adminPath(e) !== null,
    perVisitor: true,
    key: (e) => e.ip,
    entry: (e, w) => ({ n: requestsInWindow(e, w), d: adminPath(e) ?? undefined }),
    fires: (l, p) => distinct(l, (x) => x.d) >= (p.distinct ?? 5),
    attacker: (e) => e.ip,
    facts: (e, l, p) => ({
      distinct: distinct(l, (x) => x.d),
      ip: e.ip,
      window: minutes((p.windowMinutes ?? 5) * 60_000),
    }),
  },
  {
    id: "WEB-010",
    applies: (e) => request(e) && e.status === 404,
    perVisitor: true,
    key: (e) => e.ip,
    entry: (e, w) => ({ n: requestsInWindow(e, w) }),
    fires: (l, p) => sum(l) >= (p.count ?? 50),
    attacker: (e) => e.ip,
    facts: (e, l, p) => ({
      count: sum(l),
      ip: e.ip,
      window: minutes((p.windowMinutes ?? 5) * 60_000),
    }),
  },
  {
    id: "WEB-012",
    applies: (e) =>
      request(e) &&
      (e.method ?? "").toUpperCase() === "POST" &&
      /\/xmlrpc\.php$/i.test(e.path ?? ""),
    perVisitor: true,
    key: (e) => e.ip,
    entry: (e, w) => ({ n: requestsInWindow(e, w) }),
    fires: (l, p) => sum(l) >= (p.count ?? 10),
    attacker: (e) => e.ip,
    facts: (e, l, p) => ({
      count: sum(l),
      ip: e.ip,
      window: minutes((p.windowMinutes ?? 5) * 60_000),
    }),
  },
  {
    id: "RATE-001",
    applies: request,
    perVisitor: true,
    key: (e) => e.ip,
    entry: (e, w) => ({ n: requestsInWindow(e, w) }),
    fires: (l, p) => sum(l) >= (p.count ?? 300),
    attacker: (e) => e.ip,
    facts: (e, l, p) => ({
      count: sum(l),
      ip: e.ip,
      window: minutes((p.windowMinutes ?? 1) * 60_000),
    }),
  },
  {
    id: "RATE-003",
    applies: (e) => request(e) && e.status !== undefined,
    key: () => "site",
    entry: (e, w) => ({
      n: requestsInWindow(e, w),
      d: (e.status ?? 0) >= 500 ? "5xx" : "ok",
    }),
    fires: (l, p) => {
      const total = sum(l);
      const errors = sum(l.filter((x) => x.d === "5xx"));
      return total >= (p.minRequests ?? 50) && (errors / total) * 100 >= (p.percent ?? 10);
    },
    attacker: () => "site",
    facts: (_e, l, p) => {
      const total = sum(l);
      const errors = sum(l.filter((x) => x.d === "5xx"));
      return {
        errors,
        count: total,
        percent: Math.round((errors / Math.max(1, total)) * 100),
        window: minutes((p.windowMinutes ?? 5) * 60_000),
      };
    },
  },
  {
    id: "BOT-001",
    applies: (e) =>
      request(e) && SCRAPER_CLASSES.has(e.bot) && (e.method ?? "GET").toUpperCase() === "GET",
    perVisitor: true,
    key: (e) => e.ip,
    entry: (e, w) => ({ n: requestsInWindow(e, w) }),
    fires: (l, p) => sum(l) >= (p.count ?? 60),
    attacker: (e) => e.ip,
    facts: (e, l, p) => ({
      count: sum(l),
      ip: e.ip,
      bot: e.bot,
      window: minutes((p.windowMinutes ?? 1) * 60_000),
    }),
  },
];

export interface HourlyState {
  /** hourStart (ms) -> requests. */
  hours: Record<string, number>;
}

export class StatefulDetector {
  private windows = new WindowStore();
  /** rule|key -> time until which the rule stays quiet for that key. */
  private quietUntil = new Map<string, number>();
  private hours = new Map<number, number>();
  private currentHour = 0;

  constructor(
    private settings: RuleSettings,
    private readonly history: History,
  ) {}

  updateSettings(settings: RuleSettings): void {
    this.settings = settings;
  }

  private enabled(id: string): boolean {
    return this.settings.get(id)?.enabled ?? true;
  }

  private params(id: string): Readonly<Record<string, number>> {
    return { ...RULE_BY_ID.get(id)?.params, ...this.settings.get(id)?.params };
  }

  private severity(id: string): Severity {
    return RULE_BY_ID.get(id)?.severity ?? "medium";
  }

  /** Fires once per rule and key per window; the incident keeps counting meanwhile. */
  private quiet(id: string, key: string, now: number, windowMs: number): boolean {
    const k = `${id}|${key}`;
    if ((this.quietUntil.get(k) ?? 0) > now) return true;
    this.quietUntil.set(k, now + windowMs);
    if (this.quietUntil.size > MAX_KEYS) {
      for (const [qk, until] of this.quietUntil) if (until <= now) this.quietUntil.delete(qk);
    }
    return false;
  }

  async process(e: DetectionEvent): Promise<{ matches: Match[]; ongoing: Ongoing[] }> {
    const matches: Match[] = [];
    const ongoing: Ongoing[] = [];
    // Behind a proxy we don't know, a whole website's visitors share one address.
    const oneVisitor = isVisitorAddress(e.ip);
    for (const t of THRESHOLDS) {
      if (!this.enabled(t.id) || !t.applies(e) || (t.perVisitor && !oneVisitor)) continue;
      const key = t.key(e);
      if (key === null) continue;
      const p = this.params(t.id);
      const windowMs = (p.windowMinutes ?? 5) * 60_000;
      const list = this.windows.add(
        `${t.id}|${key}`,
        { ts: e.ts, ...t.entry(e, windowMs) },
        windowMs,
      );
      if (!t.fires(list, p)) continue;
      const found = {
        ruleId: t.id,
        attackerKey: t.attacker(e, list),
        facts: t.facts(e, list, p),
      };
      if (this.quiet(t.id, key, e.ts, windowMs)) ongoing.push(found);
      else
        matches.push({
          ...found,
          severity: this.severity(t.id),
          possibleSuccess: false,
          attempts: sum(list),
        });
    }
    matches.push(...(await this.sequences(e, oneVisitor)));
    const anomaly = this.trackHour(e);
    if (anomaly) matches.push(anomaly);
    return { matches, ongoing };
  }

  private async sequences(e: DetectionEvent, oneVisitor: boolean): Promise<Match[]> {
    const out: Match[] = [];
    const p4 = this.params("AUTH-004");
    const failWindow = (p4.windowMinutes ?? 30) * 60_000;
    if (failure(e) && oneVisitor) this.windows.add(`fail|${e.ip}`, { ts: e.ts, n: 1 }, failWindow);
    if (e.type !== "auth.login.success") return out;

    if (this.enabled("AUTH-004") && oneVisitor) {
      const failures = sum(this.windows.peek(`fail|${e.ip}`, e.ts, failWindow));
      if (failures >= (p4.failures ?? 5)) {
        out.push({
          ruleId: "AUTH-004",
          severity: "critical",
          attackerKey: e.ip,
          possibleSuccess: true,
          facts: { account: account(e), ip: e.ip, failures, window: minutes(failWindow) },
          attempts: failures + 1,
        });
      }
    }

    if (!e.identifierHash || !e.country) return out;
    const h = (await this.history.get(e.identifierHash)) ?? { countries: {} };
    const p5 = this.params("AUTH-005");
    const keepMs = (p5.days ?? 30) * DAY;
    const seen = Object.fromEntries(
      Object.entries(h.countries).filter(([, ts]) => e.ts - ts < keepMs),
    );
    if (this.enabled("AUTH-005") && Object.keys(seen).length > 0 && !(e.country in seen)) {
      out.push({
        ruleId: "AUTH-005",
        severity: "medium",
        attackerKey: e.ip,
        possibleSuccess: true,
        facts: {
          account: account(e),
          country: e.country,
          previous: Object.keys(seen).sort().join(", "),
          days: p5.days ?? 30,
        },
      });
    }
    const p6 = this.params("AUTH-006");
    if (this.enabled("AUTH-006") && h.last && h.last.country !== e.country) {
      const km = countryDistanceKm(h.last.country, e.country);
      const hours = Math.max((e.ts - h.last.ts) / HOUR, 1 / 60);
      // Country centroids can be far from where people actually are (London
      // and Paris are 340 km apart; the UK and French centroids 1,100 km).
      const travelled = km === null ? 0 : km - (p6.slackKm ?? 500);
      if (km !== null && travelled > 0 && travelled / hours > (p6.kmPerHour ?? 900)) {
        out.push({
          ruleId: "AUTH-006",
          severity: "high",
          attackerKey: e.ip,
          possibleSuccess: true,
          facts: {
            account: account(e),
            from: h.last.country,
            to: e.country,
            km: Math.round(km),
            minutes: Math.round(hours * 60),
            speed: Math.round(travelled / hours),
          },
        });
      }
    }
    const changed =
      !(e.country in seen) || e.ts - (seen[e.country] ?? 0) > DAY || h.last?.country !== e.country;
    if (changed) {
      await this.history.set(e.identifierHash, {
        countries: { ...seen, [e.country]: e.ts },
        last: { country: e.country, ts: e.ts },
      });
    }
    return out;
  }

  /** RATE-002: at each hour boundary, compare the finished hour with the same hour on the previous 7 days. */
  private trackHour(e: DetectionEvent): Match | null {
    if (!request(e)) return null;
    const hour = Math.floor(e.ts / HOUR) * HOUR;
    if (hour < this.currentHour) {
      // Late: counts towards its own hour, which has already been judged.
      if (this.hours.has(hour)) this.hours.set(hour, (this.hours.get(hour) ?? 0) + e.count);
      return null;
    }
    let match: Match | null = null;
    if (this.currentHour && hour > this.currentHour && this.enabled("RATE-002")) {
      const done = this.hours.get(this.currentHour) ?? 0;
      const past = [1, 2, 3, 4, 5, 6, 7]
        .map((d) => this.hours.get(this.currentHour - d * DAY))
        .filter((n): n is number => n !== undefined)
        .sort((a, b) => a - b);
      const p = this.params("RATE-002");
      if (past.length >= 3) {
        const median = past[Math.floor(past.length / 2)] ?? 0;
        if (median >= (p.minMedian ?? 20) && done > (p.factor ?? 5) * median) {
          match = {
            ruleId: "RATE-002",
            severity: "medium",
            attackerKey: "site",
            possibleSuccess: false,
            facts: { count: done, median },
          };
        }
      }
    }
    if (hour !== this.currentHour) {
      this.currentHour = hour;
      for (const h of this.hours.keys()) if (hour - h > 8 * DAY) this.hours.delete(h);
    }
    this.hours.set(hour, (this.hours.get(hour) ?? 0) + e.count);
    return match;
  }

  /** Hourly totals to persist across evictions (one write per hour). */
  hourly(): HourlyState {
    return { hours: Object.fromEntries([...this.hours].map(([h, n]) => [String(h), n])) };
  }

  restoreHourly(state: HourlyState | undefined): void {
    for (const [h, n] of Object.entries(state?.hours ?? {})) this.hours.set(Number(h), n);
  }
}
