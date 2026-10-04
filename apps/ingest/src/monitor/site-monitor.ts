/**
 * One Durable Object per site (SPEC §8, §9): sliding-window detection,
 * incident correlation, and buffered writes to D1 at most once a minute.
 * Holds no data across tenants: its id is the site id, and every write goes
 * through the scoped data layer for that org and site.
 */
import { DurableObject } from "cloudflare:workers";
import { and, eq, gt, isNull, or, inArray } from "drizzle-orm";
import { createDb, schema } from "@soc/db";
import {
  describeIncident,
  INCIDENT_IDLE_MS,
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
import type { Env } from "../env.ts";
import { isAccountEvent, targetsLoginOrAdmin } from "./events.ts";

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
  snapshot: IncidentSnapshot & { accountsSeen: string[]; ipsSeen: string[] };
  isNew: boolean;
  dirty: boolean;
}

type EventRow = typeof schema.securityEvents.$inferInsert;

const FLUSH_MS = 60_000;
const FLUSH_AT = 50;
const RELOAD_MS = 60_000;
const GUARD_EVERY_MS = 10 * 60_000;
const OVER_QUOTA_KEEP = 0.1;
const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };
const MAX_TRACKED = 500;

const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);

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

  /** Called by the ingest Worker once per signed batch (never per beacon). */
  async ingest(p: MonitorPayload): Promise<{ matches: number; stored: number }> {
    await this.load(p.orgId, p.siteId);
    const tor = await this.torExits();
    let matches = 0;
    let stored = 0;
    for (const { e, hits } of p.items) {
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
      if (this.pending.length >= FLUSH_AT) await this.flush();
      else await this.schedule();
    }
    return { matches, stored };
  }

  override async alarm(): Promise<void> {
    await this.flush();
  }

  /** Writes buffered events and changed incidents in one go. */
  async flush(now = Date.now()): Promise<{ events: number; incidents: number }> {
    if (!this.orgId) await this.restore();
    if (!this.orgId) return { events: 0, incidents: 0 };
    const scope = await createDb(this.env).forOrg(this.orgId).forSite(this.siteId);
    const events = this.pending;
    this.pending = [];
    await scope.insert(schema.securityEvents, events);
    let rows = events.length;

    const db = createDb(this.env);
    const changed = [...this.incidents.values()].filter((i) => i.dirty);
    for (const inc of changed) {
      const s = inc.snapshot;
      if (inc.isNew && s.ip && s.attackerKey === s.ip) {
        const rep = await db.ipReputation.record(s.ip, Object.keys(s.rules));
        s.reputation = rep.score;
        s.otherSites = rep.seenOnSitesCount - 1;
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
        await scope.insert(schema.incidents, {
          id: inc.id,
          status: "open",
          attackerKey: s.attackerKey,
          firstSeen: inc.firstSeen,
          ...values,
        });
        rows += 3;
      } else {
        await scope.update(schema.incidents, values, eq(schema.incidents.id, inc.id));
        rows += 2;
      }
      inc.isNew = false;
      inc.dirty = false;
    }
    for (const [key, inc] of this.incidents) {
      if (now - inc.lastSeen > INCIDENT_IDLE_MS) this.incidents.delete(key);
    }
    await this.ctx.storage.delete("pending");
    await this.reportWrites(rows, now);
    return { events: events.length, incidents: changed.length };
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
