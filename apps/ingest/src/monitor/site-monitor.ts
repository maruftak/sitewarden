/**
 * One Durable Object per site (SPEC §8, §9): sliding-window detection,
 * incident correlation, and buffered writes to D1 at most once a minute.
 * Holds no data across tenants: its id is the site id, and every write goes
 * through the scoped data layer for that org and site.
 */
import { DurableObject } from "cloudflare:workers";
import { and, eq, gt, isNull, or, inArray } from "drizzle-orm";
import { createDb, schema, type SiteScope } from "@soc/db";
import {
  describeIncident,
  INCIDENT_IDLE_MS,
  RULE_BY_ID,
  matchesAny,
  StatefulDetector,
  type DetectionEvent,
  type IncidentSnapshot,
  type ListEntry,
  type Match,
  type RuleSettings,
  type Severity,
  type SignatureHit,
} from "@soc/detections";
import { idSchema, newId, PER_SITE_SECURITY_EVENT_QUOTA } from "@soc/shared";
import { alertKind, severityRank, type AlertSeverity } from "@soc/notify";
import { ingestConfig } from "../config.ts";
import type { Env } from "../env.ts";
import { loadChannels, sendAlerts, type AlertCandidate, type Channel } from "./alerts.ts";
import { isAccountEvent, targetsLoginOrAdmin } from "./events.ts";
import { summarize } from "./summary.ts";

export interface MonitorItem {
  e: DetectionEvent;
  hits: SignatureHit[];
}

export interface MonitorPayload {
  orgId: string;
  siteId: string;
  items: MonitorItem[];
}

interface OpenIncident {
  id: string;
  firstSeen: number;
  lastSeen: number;
  snapshot: IncidentSnapshot & {
    accountsSeen: string[];
    ipsSeen: string[];
    /** A verified search engine was involved: never auto-blocked (SPEC §11). */
    searchEngine?: boolean;
    notifiedSeverity?: AlertSeverity;
    /** An alert has already said this may have worked. */
    notifiedSuccess?: boolean;
    escalatedOnce?: boolean;
  };
  isNew: boolean;
  dirty: boolean;
  /** Its reputation sighting was counted (a retried flush must not count it twice). */
  sighted?: boolean;
  /** Saved, but alerts, auto-block and the AI note haven't run yet. */
  respond?: { wasNew: boolean };
  /** Alert state changed in memory but isn't in D1 yet. */
  alertUnsaved?: boolean;
}

type EventRow = typeof schema.securityEvents.$inferInsert;

const FLUSH_MS = 60_000;
/** First retry after a failed flush; doubles up to FLUSH_MS. */
const RETRY_MS = 2_000;
const FLUSH_AT = 50;
const RELOAD_MS = 60_000;
const GUARD_EVERY_MS = 10 * 60_000;
const OVER_QUOTA_KEEP = 0.1;
const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };
const MAX_TRACKED = 500;
/** Addresses the team used the dashboard from this recently are never auto-blocked. */
const MEMBER_IP_WINDOW_MS = 30 * 86_400_000;
/** Workers AI notes per site per day (free daily allowance, SPEC §11). */
const AI_DAILY_PER_SITE = 20;

const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);

/** It may have worked, and no alert has said so yet. */
const successNews = (inc: OpenIncident) =>
  Boolean(inc.snapshot.possibleSuccess) && !inc.snapshot.notifiedSuccess;

export class SiteMonitor extends DurableObject<Env> {
  private orgId = "";
  private siteId = "";
  private detector: StatefulDetector | null = null;
  private loadedAt = 0;
  private allow: ListEntry[] = [];
  private settings: RuleSettings = new Map();
  private incidents = new Map<string, OpenIncident>();
  private pending: EventRow[] = [];
  private quota = { day: "", stored: 0, sampled: false };
  private guard = { factor: 1, unreported: 0, at: 0 };
  private tor: { set: ReadonlySet<string>; at: number } = { set: new Set(), at: 0 };
  private savedHour = 0;
  private site = { domain: "", timezone: "UTC" };
  private channels: { list: Channel[]; at: number } = { list: [], at: 0 };
  private ai = { day: "", n: 0 };
  private failures = 0;
  private teamIps: { set: ReadonlySet<string>; at: number } = { set: new Set(), at: 0 };

  /** Called by the ingest Worker once per signed batch (never per beacon). */
  async ingest(p: MonitorPayload): Promise<{ matches: number; stored: number }> {
    await this.load(p.orgId, p.siteId);
    const tor = await this.torExits();
    let matches = 0;
    let stored = 0;
    // Sequence rules need time order; a batch can arrive out of order.
    const items = [...p.items].sort((a, b) => a.e.ts - b.e.ts);
    for (const { e, hits } of items) {
      e.tor = tor.has(e.ip);
      if (matchesAny({ ip: e.ip, asn: e.asn, country: e.country, ua: e.ua }, this.allow, e.ts))
        continue;
      const enabled = (id: string) => this.settings.get(id)?.enabled ?? true;
      const found: Match[] = [
        ...hits.filter((h) => enabled(h.ruleId)).map((h) => ({ ...h, attackerKey: e.ip })),
        ...(await (this.detector as StatefulDetector).process(e)),
      ];
      matches += found.length;
      let incidentId: string | null = null;
      for (const m of found) incidentId = this.correlate(m, e);
      if (found.length > 0 || isAccountEvent(e)) {
        if (this.keep(e.ts)) {
          this.pending.push(this.row(e, found, incidentId));
          stored += 1;
        }
      }
    }
    await this.saveHourly();
    if (this.pending.length || [...this.incidents.values()].some((i) => i.dirty)) {
      await this.ctx.storage.put("pending", this.pending);
      // High and critical alerts can't wait for the minute flush (SPEC §15 M4: within 60 s).
      if (this.pending.length >= FLUSH_AT || this.urgentAlert()) await this.flushOrRetry();
      else await this.schedule();
    }
    return { matches, stored };
  }

  private urgentAlert(): boolean {
    return [...this.incidents.values()].some((inc) => {
      if (!inc.dirty) return false;
      const severity = describeIncident(inc.snapshot).severity;
      const kind = alertKind(
        inc.isNew,
        severity,
        inc.snapshot.notifiedSeverity,
        Boolean(inc.snapshot.escalatedOnce),
        successNews(inc),
      );
      return kind !== null && severityRank(severity) >= severityRank("high");
    });
  }

  override async alarm(): Promise<void> {
    await this.flushOrRetry();
  }

  /**
   * A failed flush keeps everything it hadn't written (events stay buffered,
   * incidents stay dirty) and tries again shortly, backing off to a minute.
   */
  private async flushOrRetry(): Promise<void> {
    try {
      await this.flush();
      this.failures = 0;
    } catch (err) {
      this.failures += 1;
      // Name only: D1 errors can carry query parameters, which are attacker data.
      console.error("monitor flush failed", err instanceof Error ? err.name : "unknown");
      const delay = Math.min(FLUSH_MS, RETRY_MS * 2 ** (this.failures - 1));
      await this.ctx.storage.setAlarm(Date.now() + delay);
    }
  }

  /** Writes buffered events and changed incidents in one go. */
  async flush(now = Date.now()): Promise<{ events: number; incidents: number }> {
    if (!this.orgId) await this.restore();
    if (!this.orgId) return { events: 0, incidents: 0 };
    const scope = await createDb(this.env).forOrg(this.orgId).forSite(this.siteId);
    // Events that arrive while this runs are buffered behind these.
    const events = this.pending;
    this.pending = [];
    try {
      await scope.insert(schema.securityEvents, events, { ignoreExisting: true });
    } catch (err) {
      this.pending = [...events, ...this.pending];
      throw err;
    }
    if (this.pending.length) await this.ctx.storage.put("pending", this.pending);
    else await this.ctx.storage.delete("pending");
    let rows = events.length;

    const db = createDb(this.env);
    const changed = [...this.incidents.values()].filter((i) => i.dirty);
    for (const inc of changed) {
      const s = inc.snapshot;
      if (inc.isNew && !inc.sighted && s.ip && s.attackerKey === s.ip) {
        const rep = await db.ipReputation.record(s.ip, Object.keys(s.rules));
        s.reputation = rep.score;
        s.otherSites = rep.seenOnSitesCount - 1;
        inc.sighted = true;
        rows += 1;
      }
      const text = describeIncident(s);
      const values = {
        severity: text.severity,
        riskScore: text.riskScore,
        title: text.title,
        lastSeen: inc.lastSeen,
        eventCount: s.eventCount,
        techniques: text.techniques,
        summarySimple: text.summarySimple,
        summaryExpert: text.summaryExpert,
        actions: text.actions,
        snapshot: s as unknown as Record<string, unknown>,
      };
      if (inc.isNew) {
        await scope.insert(
          schema.incidents,
          {
            id: inc.id,
            status: "open",
            attackerKey: s.attackerKey,
            firstSeen: inc.firstSeen,
            ...values,
          },
          { ignoreExisting: true },
        );
        rows += 3;
      } else {
        await scope.update(schema.incidents, values, eq(schema.incidents.id, inc.id));
        rows += 2;
      }
      inc.respond = { wasNew: Boolean(inc.respond?.wasNew) || inc.isNew };
      inc.isNew = false;
      inc.dirty = false;
    }
    // Includes incidents saved by an earlier flush whose response failed.
    const due = [...this.incidents.values()].filter((i) => i.respond);
    rows += await this.respond(
      scope,
      due.map((inc) => ({
        inc,
        wasNew: Boolean(inc.respond?.wasNew),
        text: describeIncident(inc.snapshot),
      })),
      now,
    );
    for (const [key, inc] of this.incidents) {
      if (now - inc.lastSeen > INCIDENT_IDLE_MS) this.incidents.delete(key);
    }
    await this.reportWrites(rows, now);
    return { events: events.length, incidents: changed.length };
  }

  /** Alerts, auto-blocks and AI notes for incidents that just changed. Returns rows written. */
  private async respond(
    scope: SiteScope,
    changed: { inc: OpenIncident; wasNew: boolean; text: ReturnType<typeof describeIncident> }[],
    now: number,
  ): Promise<number> {
    if (!changed.length) return 0;
    let rows = 0;
    const config = ingestConfig(this.env);
    const orgScope = createDb(this.env).forOrg(this.orgId);
    if (now - this.channels.at > RELOAD_MS) {
      this.channels = { list: await loadChannels(orgScope, config.encryptionKey), at: now };
    }
    const candidates: AlertCandidate[] = changed.map(({ inc, wasNew, text }) => ({
      id: inc.id,
      // Already alerted on an earlier, partly failed attempt: not new again.
      isNew: wasNew && inc.snapshot.notifiedSeverity === undefined,
      severity: text.severity,
      notified: inc.snapshot.notifiedSeverity,
      escalated: Boolean(inc.snapshot.escalatedOnce),
      title: text.title,
      riskScore: text.riskScore,
      summary: text.summarySimple,
      actions: text.actions,
      possibleSuccess: inc.snapshot.possibleSuccess,
      successNews: successNews(inc),
    }));
    if (this.channels.list.length) {
      const outcomes = await sendAlerts({
        scope: orgScope,
        config,
        channels: this.channels.list,
        incidents: candidates,
        site: { id: this.siteId, domain: this.site.domain },
        now,
      });
      for (const { inc } of changed) {
        const o = outcomes.get(inc.id);
        if (!o) continue;
        inc.snapshot.notifiedSeverity = o.notified;
        inc.snapshot.escalatedOnce = o.escalated;
        inc.snapshot.notifiedSuccess = o.notifiedSuccess;
        inc.alertUnsaved = true;
      }
    }
    for (const { inc } of changed) {
      if (!inc.alertUnsaved) continue;
      await scope.update(
        schema.incidents,
        { snapshot: inc.snapshot as unknown as Record<string, unknown> },
        eq(schema.incidents.id, inc.id),
      );
      inc.alertUnsaved = false;
      rows += 2;
    }
    for (const { inc, wasNew } of changed) {
      if (wasNew) rows += await this.autoBlock(scope, inc, now);
    }
    for (const { inc, wasNew, text } of changed) {
      if (
        wasNew &&
        this.env.AI &&
        severityRank(text.severity) >= severityRank("medium") &&
        this.aiBudget(now)
      ) {
        this.ctx.waitUntil(this.aiNote(inc, text));
      }
    }
    for (const { inc } of changed) inc.respond = undefined;
    return rows;
  }

  /**
   * Opt-in auto-block (SPEC §11): a rule with autoBlockHours > 0 blocks the
   * source for that long. Never a verified search engine, never an allowlisted
   * source (they never reach here), never an address the org's own members
   * use, never anything but a single address.
   */
  private async autoBlock(scope: SiteScope, inc: OpenIncident, now: number): Promise<number> {
    const s = inc.snapshot;
    if (!s.ip || s.attackerKey !== s.ip || s.searchEngine) return 0;
    const hours = Math.max(
      0,
      ...Object.keys(s.rules).map((r) => this.settings.get(r)?.params.autoBlockHours ?? 0),
    );
    if (!hours) return 0;
    if ((await this.memberIps(now)).has(s.ip.toLowerCase())) return 0;
    const active = await scope.first(
      schema.lists,
      and(
        eq(schema.lists.kind, "block"),
        eq(schema.lists.value, s.ip),
        or(isNull(schema.lists.expiresAt), gt(schema.lists.expiresAt, now)),
      ),
    );
    if (active) return 0;
    const rule =
      Object.keys(s.rules).find((r) => (this.settings.get(r)?.params.autoBlockHours ?? 0) > 0) ??
      "";
    await scope.insert(schema.lists, {
      id: newId(now),
      kind: "block",
      match: "ip",
      value: s.ip,
      reason: `Auto-blocked: ${RULE_BY_ID.get(rule)?.name ?? rule}`,
      expiresAt: now + hours * 3_600_000,
    });
    await createDb(this.env)
      .forOrg(this.orgId)
      .insert(schema.auditLog, {
        id: newId(now),
        actorId: "system",
        action: "list.block.auto",
        target: s.ip,
        ip: null,
        ts: now,
      });
    return 3;
  }

  /** Where the org's own members sign in from, refreshed at most once a minute. */
  private async memberIps(now: number): Promise<ReadonlySet<string>> {
    if (now - this.teamIps.at > RELOAD_MS) {
      const list = await createDb(this.env).organizations.memberIps(
        this.orgId,
        now - MEMBER_IP_WINDOW_MS,
      );
      this.teamIps = { set: new Set(list), at: now };
    }
    return this.teamIps.set;
  }

  private aiBudget(now: number): boolean {
    const today = day(now);
    if (this.ai.day !== today) this.ai = { day: today, n: 0 };
    if (this.ai.n >= AI_DAILY_PER_SITE) return false;
    this.ai.n += 1;
    return true;
  }

  private async aiNote(
    inc: OpenIncident,
    text: ReturnType<typeof describeIncident>,
  ): Promise<void> {
    try {
      const note = await summarize(this.env.AI as Ai, inc.snapshot, text);
      if (!note) return;
      const scope = await createDb(this.env).forOrg(this.orgId).forSite(this.siteId);
      await scope.update(schema.incidents, { aiSummary: note }, eq(schema.incidents.id, inc.id));
    } catch (err) {
      console.error("ai summary failed", err instanceof Error ? err.name : "unknown");
    }
  }

  /** Open incidents, newest activity first (diagnostics and tests). */
  open(): { id: string; attackerKey: string; rules: Record<string, number> }[] {
    return [...this.incidents.values()].map((i) => ({
      id: i.id,
      attackerKey: i.snapshot.attackerKey,
      rules: i.snapshot.rules,
    }));
  }

  private correlate(m: Match, e: DetectionEvent): string {
    const existing = this.incidents.get(m.attackerKey);
    const inc =
      existing && e.ts - existing.lastSeen <= INCIDENT_IDLE_MS
        ? existing
        : this.newIncident(m.attackerKey, e);
    const s = inc.snapshot;
    s.rules[m.ruleId] = (s.rules[m.ruleId] ?? 0) + 1;
    const prev = s.severities[m.ruleId];
    if (!prev || SEVERITY_RANK[m.severity] > SEVERITY_RANK[prev])
      s.severities[m.ruleId] = m.severity;
    s.facts[m.ruleId] = m.facts;
    s.eventCount += e.count;
    s.possibleSuccess ||= m.possibleSuccess;
    s.targetsLoginOrAdmin ||= targetsLoginOrAdmin(e);
    s.tor ||= e.tor;
    s.hosting ||= e.hosting;
    s.searchEngine ||= e.bot === "search_engine";
    if (
      e.identifierHash &&
      !s.accountsSeen.includes(e.identifierHash.slice(0, 12)) &&
      s.accountsSeen.length < MAX_TRACKED
    ) {
      s.accountsSeen.push(e.identifierHash.slice(0, 12));
    }
    if (!s.ipsSeen.includes(e.ip) && s.ipsSeen.length < MAX_TRACKED) s.ipsSeen.push(e.ip);
    s.accounts = s.accountsSeen.length;
    s.ips = s.ipsSeen.length;
    inc.lastSeen = e.ts;
    inc.dirty = true;
    this.incidents.set(m.attackerKey, inc);
    return inc.id;
  }

  private newIncident(attackerKey: string, e: DetectionEvent): OpenIncident {
    const byIp = attackerKey === e.ip;
    return {
      id: newId(e.ts),
      firstSeen: e.ts,
      lastSeen: e.ts,
      isNew: true,
      dirty: true,
      snapshot: {
        attackerKey,
        rules: {},
        severities: {},
        facts: {},
        eventCount: 0,
        accounts: 0,
        ips: 0,
        possibleSuccess: false,
        targetsLoginOrAdmin: false,
        ip: byIp ? e.ip : undefined,
        country: byIp ? e.country : undefined,
        asn: byIp ? e.asn : undefined,
        hosting: byIp && e.hosting,
        tor: byIp && e.tor,
        accountsSeen: [],
        ipsSeen: [],
      },
    };
  }

  private row(e: DetectionEvent, found: Match[], incidentId: string | null): EventRow {
    const severity = found.reduce<Severity>(
      (max, m) => (SEVERITY_RANK[m.severity] > SEVERITY_RANK[max] ? m.severity : max),
      "low",
    );
    return {
      id: newId(e.ts),
      orgId: this.orgId,
      siteId: this.siteId,
      ts: e.ts,
      source: e.source,
      type: e.type,
      severity,
      ip: e.ip,
      country: e.country ?? null,
      asn: e.asn ?? null,
      userAgent: e.ua ?? null,
      method: e.method ?? null,
      path: e.path ?? null,
      queryRedacted: e.query ?? null,
      status: e.status ?? null,
      identifierHash: e.identifierHash ?? null,
      identifierHint: e.identifierHint ?? null,
      ruleIds: [...new Set(found.map((m) => m.ruleId))],
      incidentId,
      raw: JSON.stringify({
        reason: e.reason,
        count: e.count,
        bot: e.bot,
        tor: e.tor || undefined,
      }).slice(0, 4096),
    };
  }

  /** Per-site daily quota (SPEC §4): past it, keep a sample and say so on the dashboard. */
  private keep(ts: number): boolean {
    const today = day(ts);
    if (this.quota.day !== today) this.quota = { day: today, stored: 0, sampled: false };
    const factor = this.guard.factor;
    if (this.quota.stored < PER_SITE_SECURITY_EVENT_QUOTA * factor) {
      this.quota.stored += 1;
      return true;
    }
    if (!this.quota.sampled) {
      this.quota.sampled = true;
      this.ctx.waitUntil(this.markSampling(today));
    }
    if (Math.random() < OVER_QUOTA_KEEP * factor) {
      this.quota.stored += 1;
      return true;
    }
    return false;
  }

  private async markSampling(today: string): Promise<void> {
    const scope = createDb(this.env).forOrg(this.orgId);
    const site = await scope.first(schema.sites, eq(schema.sites.id, this.siteId));
    if (!site || site.settings.samplingDay === today) return;
    await scope.update(
      schema.sites,
      { settings: { ...site.settings, samplingDay: today } },
      eq(schema.sites.id, this.siteId),
    );
  }

  private async reportWrites(rows: number, now: number): Promise<void> {
    this.guard.unreported += rows;
    if (now - this.guard.at < GUARD_EVERY_MS) return;
    const guard = this.env.BUDGET_GUARD.get(this.env.BUDGET_GUARD.idFromName("global"));
    const { factor } = await guard.report(this.guard.unreported, now);
    this.guard = { factor, unreported: 0, at: now };
  }

  private async schedule(): Promise<void> {
    const at = Date.now() + FLUSH_MS;
    const current = await this.ctx.storage.getAlarm();
    if (current === null || current > at) await this.ctx.storage.setAlarm(at);
  }

  private async load(orgId: string, siteId: string): Promise<void> {
    if (!idSchema.safeParse(orgId).success || !idSchema.safeParse(siteId).success)
      throw new Error("bad ids");
    if (this.siteId && this.siteId !== siteId) throw new Error("monitor serves one site only");
    const first = !this.siteId;
    this.orgId = orgId;
    this.siteId = siteId;
    if (first) {
      await this.ctx.storage.put("ids", { orgId, siteId });
      this.pending = (await this.ctx.storage.get<EventRow[]>("pending")) ?? [];
    }
    const now = Date.now();
    if (!first && now - this.loadedAt < RELOAD_MS) return;
    this.loadedAt = now;
    const scope = await createDb(this.env).forOrg(orgId).forSite(siteId);
    const [lists, overrides] = await Promise.all([
      scope.select(schema.lists, {
        where: and(
          eq(schema.lists.kind, "allow"),
          or(isNull(schema.lists.expiresAt), gt(schema.lists.expiresAt, now)),
        ),
        limit: 500,
      }),
      scope.select(schema.ruleOverrides, { limit: 100 }),
    ]);
    this.allow = lists.map((l) => ({ match: l.match, value: l.value, expiresAt: l.expiresAt }));
    const site = await createDb(this.env)
      .forOrg(orgId)
      .first(schema.sites, eq(schema.sites.id, siteId));
    if (site) this.site = { domain: site.domainDisplay, timezone: site.timezone };
    this.settings = new Map(
      overrides.map((o) => [
        o.ruleId,
        { enabled: o.enabled, params: o.params as Record<string, number> },
      ]),
    );
    if (this.detector) {
      this.detector.updateSettings(this.settings);
    } else {
      this.detector = new StatefulDetector(this.settings, {
        get: (k) => this.ctx.storage.get(`login:${k}`),
        set: (k, v) => this.ctx.storage.put(`login:${k}`, v),
      });
      this.detector.restoreHourly(await this.ctx.storage.get("hourly"));
    }
    if (first) {
      const open = await scope.select(schema.incidents, {
        where: and(
          inArray(schema.incidents.status, ["open", "acknowledged"]),
          gt(schema.incidents.lastSeen, now - INCIDENT_IDLE_MS),
        ),
        limit: 200,
      });
      for (const row of open) {
        const snapshot = row.snapshot as unknown as OpenIncident["snapshot"];
        if (!snapshot?.attackerKey) continue;
        this.incidents.set(row.attackerKey, {
          id: row.id,
          firstSeen: row.firstSeen,
          lastSeen: row.lastSeen,
          snapshot,
          isNew: false,
          dirty: false,
        });
      }
    }
  }

  /** After an eviction, an alarm can arrive before any ingest call. */
  private async restore(): Promise<void> {
    const ids = await this.ctx.storage.get<{ orgId: string; siteId: string }>("ids");
    if (ids) await this.load(ids.orgId, ids.siteId);
  }

  private async saveHourly(): Promise<void> {
    const hour = Math.floor(Date.now() / 3_600_000);
    if (hour === this.savedHour || !this.detector) return;
    this.savedHour = hour;
    await this.ctx.storage.put("hourly", this.detector.hourly());
  }

  /** Tor exit addresses, refreshed hourly by the jobs Worker into KV (cached here for an hour). */
  private async torExits(now = Date.now()): Promise<ReadonlySet<string>> {
    if (now - this.tor.at < 3_600_000) return this.tor.set;
    const list = await this.env.INTEL.get<string[]>("tor:exits", "json");
    this.tor = { set: new Set(list ?? []), at: now };
    return this.tor.set;
  }
}
