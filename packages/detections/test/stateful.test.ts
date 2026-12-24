import { describe, expect, test } from "vitest";
import {
  StatefulDetector,
  WindowStore,
  type History,
  type LoginHistory,
} from "../src/rules/stateful.ts";
import type { DetectionEvent, Match, RuleSettings } from "../src/rules/types.ts";
import { ev, now, tick } from "./fixtures/events.ts";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

function memoryHistory(): History & { data: Map<string, LoginHistory> } {
  const data = new Map<string, LoginHistory>();
  return { data, get: async (k) => data.get(k), set: async (k, v) => void data.set(k, v) };
}

function detector(settings: RuleSettings = new Map()) {
  return new StatefulDetector(settings, memoryHistory());
}

const judge = async (d: StatefulDetector, e: DetectionEvent) => (await d.process(e)).matches;

async function feed(d: StatefulDetector, events: DetectionEvent[]): Promise<Match[]> {
  const out: Match[] = [];
  for (const e of events) out.push(...(await judge(d, e)));
  return out;
}

const ids = (m: Match[]) => m.map((x) => x.ruleId);
const times = <T>(n: number, f: (i: number) => T) => Array.from({ length: n }, (_, i) => f(i));
const fail = (over: Partial<DetectionEvent> = {}) =>
  ev({
    type: "auth.login.failure",
    ts: tick(),
    identifierHash: "acct-1",
    identifierHint: "a***@e***.com",
    ...over,
  });

describe("folded and late traffic (edge connector)", () => {
  const folded = (i: number, over: Partial<DetectionEvent> = {}) =>
    ev({ ts: now() + i * 100, path: `/assets/${i}.js`, count: 6, spanMs: 250_000, ...over });

  test("one person opening six pages in five minutes is not a flood", async () => {
    tick(HOUR);
    expect(
      ids(
        await feed(
          detector(),
          times(60, (i) => folded(i)),
        ),
      ),
    ).toEqual([]);
  });

  test("the same count inside one minute is", async () => {
    tick(HOUR);
    expect(
      ids(
        await feed(
          detector(),
          times(60, (i) => folded(i, { spanMs: 20_000 })),
        ),
      ),
    ).toContain("RATE-001");
  });

  test("a late event is judged by its own minute, not by what came after it", async () => {
    tick(HOUR);
    const d = detector();
    const t = now();
    await feed(
      d,
      times(290, () => ev({ ts: t + 4 * 60_000, path: "/a" })),
    );
    expect(
      ids(
        await feed(
          d,
          times(20, () => ev({ ts: t, path: "/a" })),
        ),
      ),
    ).toEqual([]);
    // ...and doesn't make the detector forget the later ones.
    expect(
      ids(
        await feed(
          d,
          times(10, () => ev({ ts: t + 4 * 60_000, path: "/a" })),
        ),
      ),
    ).toContain("RATE-001");
  });

  test("an hour that has been judged isn't judged again by a late event", async () => {
    const d = detector();
    const base = Math.ceil(now() / HOUR) * HOUR + 30 * DAY;
    for (let day = 4; day >= 1; day--) {
      await judge(d, ev({ ts: base - day * DAY, count: 30, spanMs: HOUR, ip: `192.0.2.${day}` }));
    }
    await judge(d, ev({ ts: base, count: 200, spanMs: HOUR, ip: "192.0.2.9" }));
    const next = await judge(d, ev({ ts: base + HOUR + 1 }));
    expect(ids(next)).toEqual(["RATE-002"]);
    expect(await judge(d, ev({ ts: base + HOUR - 1 }))).toEqual([]);
    expect(ids(await judge(d, ev({ ts: base + HOUR + 2 })))).toEqual([]);
  });
});

describe("login rules", () => {
  test("AUTH-010 spots password guessing from traffic alone", async () => {
    const post = (over: Partial<DetectionEvent> = {}) =>
      ev({ ts: tick(), method: "POST", path: "/login", ip: "192.0.2.77", status: 302, ...over });
    const d = detector();
    expect(
      ids(
        await feed(
          d,
          times(19, () => post()),
        ),
      ),
    ).not.toContain("AUTH-010");
    const [m] = await feed(d, [post()]);
    expect(m).toMatchObject({
      ruleId: "AUTH-010",
      severity: "high",
      attackerKey: "192.0.2.77",
      facts: { count: 20, path: "/login" },
    });
    // Twenty people reading the login page, or signing in from twenty places, are fine.
    expect(
      ids(
        await feed(
          detector(),
          times(40, () => post({ method: "GET" })),
        ),
      ),
    ).toEqual([]);
    expect(
      ids(
        await feed(
          detector(),
          times(40, (i) => post({ ip: `198.51.100.${i}` })),
        ),
      ),
    ).not.toContain("AUTH-010");
  });

  test("AUTH-001 fires once at 10 failures for one account; 9 stay quiet", async () => {
    const d = detector();
    expect(
      ids(
        await feed(
          d,
          times(9, () => fail()),
        ),
      ),
    ).not.toContain("AUTH-001");
    const m = await feed(d, [fail(), fail()]);
    expect(ids(m).filter((x) => x === "AUTH-001")).toHaveLength(1);
    expect(m.find((x) => x.ruleId === "AUTH-001")).toMatchObject({
      attackerKey: "203.0.113.7",
      facts: { count: 10, ips: 1 },
    });
  });

  test("the attempts before the alarm count, and so do those after it, without a new alarm", async () => {
    tick(HOUR);
    const d = detector();
    for (let i = 0; i < 9; i++) expect((await d.process(fail())).ongoing).toEqual([]);
    const [alarm] = (await d.process(fail())).matches;
    expect(alarm).toMatchObject({ ruleId: "AUTH-001", attempts: 10 });
    const next = await d.process(fail());
    expect(next.matches).toEqual([]);
    expect(next.ongoing).toMatchObject([{ ruleId: "AUTH-001", facts: { count: 11 } }]);
  });

  test("AUTH-001 from rotating addresses is keyed by the account", async () => {
    const d = detector();
    const m = await feed(
      d,
      times(10, (i) => fail({ identifierHash: "acct-r", ip: `198.51.100.${i}` })),
    );
    expect(m.find((x) => x.ruleId === "AUTH-001")?.attackerKey).toMatch(/^account:/);
  });

  test("AUTH-002 needs many accounts from one address", async () => {
    const stuffing = await feed(
      detector(),
      times(20, (i) => fail({ identifierHash: `acct-${i % 10}`, ip: "192.0.2.50" })),
    );
    expect(ids(stuffing)).toContain("AUTH-002");
    const oneAccount = await feed(
      detector(),
      times(25, () => fail({ ip: "192.0.2.51" })),
    );
    expect(ids(oneAccount)).not.toContain("AUTH-002");
  });

  test("AUTH-003 spraying: many accounts, several addresses, few tries each", async () => {
    const spray = times(60, (i) =>
      fail({ identifierHash: `acct-${i % 30}`, ip: `198.51.100.${i % 6}` }),
    );
    expect(ids(await feed(detector(), spray))).toContain("AUTH-003");
    const oneIp = times(60, (i) => fail({ identifierHash: `acct-${i % 30}`, ip: "198.51.100.9" }));
    expect(ids(await feed(detector(), oneIp))).not.toContain("AUTH-003");
    const heavy = times(160, (i) =>
      fail({ identifierHash: `acct-${i % 30}`, ip: `198.51.100.${i % 6}` }),
    );
    const m = await feed(detector(), heavy);
    expect(m.filter((x) => x.ruleId === "AUTH-003").length).toBeLessThanOrEqual(1);
  });

  test("AUTH-004 success after five failures from that address is critical", async () => {
    const d = detector();
    await feed(
      d,
      times(5, () => fail({ ip: "203.0.113.90", identifierHash: `x${Math.random()}` })),
    );
    const [m] = await judge(d, ev({ type: "auth.login.success", ip: "203.0.113.90", ts: tick() }));
    expect(m).toMatchObject({
      ruleId: "AUTH-004",
      severity: "critical",
      possibleSuccess: true,
      facts: { failures: 5 },
    });
    expect(
      ids(await judge(d, ev({ type: "auth.login.success", ip: "203.0.113.91", ts: tick() }))),
    ).toEqual([]);
  });

  test("AUTH-004 needs five", async () => {
    const d = detector();
    await feed(
      d,
      times(4, () => fail({ ip: "203.0.113.92" })),
    );
    expect(
      ids(await judge(d, ev({ type: "auth.login.success", ip: "203.0.113.92", ts: tick() }))),
    ).not.toContain("AUTH-004");
  });

  test("AUTH-005 new country after a baseline; first login never alerts; old countries expire", async () => {
    const d = detector();
    const login = (country: string, at: number) =>
      judge(d, ev({ type: "auth.login.success", identifierHash: "acct-c", country, ts: at }));
    const t0 = now();
    expect(ids(await login("GB", t0))).toEqual([]);
    expect(ids(await login("GB", t0 + DAY + 1))).toEqual([]);
    expect(ids(await login("TR", t0 + 10 * DAY))).toEqual(["AUTH-005"]);
    // Every country last seen over 30 days ago: no baseline, no alert.
    expect(ids(await login("JP", t0 + 60 * DAY))).toEqual([]);
  });

  test("AUTH-006 impossible travel; neighbours and unknown countries are fine", async () => {
    const d = detector();
    const login = (country: string, at: number) =>
      judge(d, ev({ type: "auth.login.success", identifierHash: "acct-t", country, ts: at }));
    const t0 = now() + 100 * DAY;
    await login("GB", t0);
    const far = await login("US", t0 + HOUR);
    expect(far.find((m) => m.ruleId === "AUTH-006")).toMatchObject({
      severity: "high",
      facts: { from: "GB", to: "US" },
    });
    const d2 = detector();
    await judge(d2, ev({ type: "auth.login.success", identifierHash: "n", country: "GB", ts: t0 }));
    expect(
      ids(
        await judge(
          d2,
          ev({ type: "auth.login.success", identifierHash: "n", country: "FR", ts: t0 + HOUR }),
        ),
      ),
    ).not.toContain("AUTH-006");
    expect(
      ids(
        await judge(
          d2,
          ev({ type: "auth.login.success", identifierHash: "n", country: "ZZ", ts: t0 + 2 * HOUR }),
        ),
      ),
    ).not.toContain("AUTH-006");
  });

  test("login history is only written when something changed", async () => {
    const h = memoryHistory();
    let writes = 0;
    const counting: History = { get: h.get, set: async (k, v) => ((writes += 1), h.set(k, v)) };
    const d = new StatefulDetector(new Map(), counting);
    const at = now();
    for (let i = 0; i < 5; i++)
      await judge(
        d,
        ev({ type: "auth.login.success", identifierHash: "w", country: "GB", ts: at + i * 1000 }),
      );
    expect(writes).toBe(1);
    await judge(d, ev({ type: "auth.login.success", identifierHash: "w", ts: at }));
    expect(writes).toBe(1);
  });

  test("AUTH-008 MFA fatigue", async () => {
    const m = await feed(
      detector(),
      times(5, () => ev({ type: "auth.mfa.failure", identifierHash: "m", ts: tick() })),
    );
    expect(ids(m)).toContain("AUTH-008");
  });
});

describe("web and rate rules", () => {
  const get = (path: string, over: Partial<DetectionEvent> = {}) =>
    ev({ path, ts: tick(100), ...over });

  test("WEB-008 five different admin paths; one path five times is fine", async () => {
    const paths = ["/wp-admin", "/administrator", "/phpmyadmin", "/admin.php", "/cpanel"];
    expect(
      ids(
        await feed(
          detector(),
          paths.map((p) => get(p, { status: 404 })),
        ),
      ),
    ).toContain("WEB-008");
    expect(
      ids(
        await feed(
          detector(),
          times(5, () => get("/wp-admin")),
        ),
      ),
    ).not.toContain("WEB-008");
  });

  test("WEB-010 fifty not-founds, counting pre-aggregated events", async () => {
    expect(ids(await feed(detector(), [get("/a", { status: 404, count: 49 })]))).not.toContain(
      "WEB-010",
    );
    expect(ids(await feed(detector(), [get("/a", { status: 404, count: 50 })]))).toContain(
      "WEB-010",
    );
  });

  test("WEB-012 XML-RPC bursts are POSTs only", async () => {
    expect(
      ids(
        await feed(
          detector(),
          times(10, () => get("/xmlrpc.php", { method: "POST" })),
        ),
      ),
    ).toContain("WEB-012");
    expect(
      ids(
        await feed(
          detector(),
          times(10, () => get("/xmlrpc.php")),
        ),
      ),
    ).not.toContain("WEB-012");
  });

  test("RATE-001 flood at 300 a minute", async () => {
    expect(ids(await feed(detector(), [get("/", { count: 299 })]))).not.toContain("RATE-001");
    expect(ids(await feed(detector(), [get("/", { count: 300 })]))).toContain("RATE-001");
  });

  test("RATE-003 error spike needs volume and a share above 10%", async () => {
    const spike = [get("/", { count: 85 }), get("/x", { status: 503, count: 15 })];
    expect((await feed(detector(), spike)).find((m) => m.ruleId === "RATE-003")).toMatchObject({
      attackerKey: "site",
      facts: { percent: 15 },
    });
    expect(
      ids(await feed(detector(), [get("/", { count: 30 }), get("/x", { status: 500, count: 10 })])),
    ).not.toContain("RATE-003");
  });

  test("BOT-001 scrapers but never people", async () => {
    expect(ids(await feed(detector(), [get("/p", { bot: "automation", count: 60 })]))).toContain(
      "BOT-001",
    );
    expect(ids(await feed(detector(), [get("/p", { count: 60 })]))).not.toContain("BOT-001");
  });

  test("RATE-002 hour five times above the same hour's median over the last week", async () => {
    const d = detector();
    const base = Math.floor((now() + 400 * DAY) / DAY) * DAY + 10 * HOUR;
    for (let day = 0; day < 7; day++) await judge(d, ev({ ts: base + day * DAY, count: 100 }));
    await judge(d, ev({ ts: base + 7 * DAY, count: 600 }));
    const m = await judge(d, ev({ ts: base + 7 * DAY + HOUR, count: 1 }));
    expect(m.find((x) => x.ruleId === "RATE-002")).toMatchObject({
      attackerKey: "site",
      facts: { count: 600, median: 100 },
    });

    const calm = detector();
    for (let day = 0; day < 7; day++) await judge(calm, ev({ ts: base + day * DAY, count: 100 }));
    await judge(calm, ev({ ts: base + 7 * DAY, count: 400 }));
    expect(ids(await judge(calm, ev({ ts: base + 7 * DAY + HOUR })))).not.toContain("RATE-002");

    const young = detector();
    for (let day = 0; day < 2; day++) await judge(young, ev({ ts: base + day * DAY, count: 100 }));
    await judge(young, ev({ ts: base + 2 * DAY, count: 5000 }));
    expect(ids(await judge(young, ev({ ts: base + 2 * DAY + HOUR })))).not.toContain("RATE-002");
  });

  test("hourly totals survive an eviction", async () => {
    const d = detector();
    const t = Math.floor((now() + 500 * DAY) / HOUR) * HOUR;
    await judge(d, ev({ ts: t, count: 7 }));
    const saved = d.hourly();
    const restored = detector();
    restored.restoreHourly(saved);
    restored.restoreHourly(undefined);
    expect(restored.hourly()).toEqual(saved);
  });
});

describe("visitors who all look the same", () => {
  test.each(["unknown", "127.0.0.1", "172.17.0.1", "104.16.0.1"])(
    "behind %s nobody is called a flood, a guesser or an intruder",
    async (ip) => {
      tick(HOUR);
      const d = detector();
      const busy = await feed(d, [
        ...times(400, (i) => ev({ ip, ts: now() + i * 10, path: `/p${i}`, status: 404 })),
        ...times(30, (i) => fail({ ip, identifierHash: `acct-${i % 12}` })),
        ev({ ip, ts: tick(), type: "auth.login.success", identifierHash: "acct-20" }),
      ]);
      expect(ids(busy)).toEqual([]);
      // One account under attack is still recognised: that needs no address.
      const guesses = await feed(
        d,
        times(10, () => fail({ ip, identifierHash: "acct-99" })),
      );
      expect(ids(guesses)).toEqual(["AUTH-001"]);
    },
  );
});

describe("settings", () => {
  test("a disabled rule never fires", async () => {
    const d = detector(new Map([["RATE-001", { enabled: false, params: {} }]]));
    expect(ids(await feed(d, [ev({ count: 1000, ts: tick() })]))).not.toContain("RATE-001");
  });

  test("thresholds can be tuned per site", async () => {
    const d = detector(new Map([["AUTH-001", { enabled: true, params: { count: 3 } }]]));
    expect(
      ids(
        await feed(
          d,
          times(3, () => fail({ identifierHash: "tuned" })),
        ),
      ),
    ).toContain("AUTH-001");
    d.updateSettings(new Map());
    expect(
      ids(
        await feed(
          d,
          times(3, () => fail({ identifierHash: "tuned-2" })),
        ),
      ),
    ).not.toContain("AUTH-001");
  });

  test("disabled sequence and anomaly rules", async () => {
    const off = (id: string) => [id, { enabled: false, params: {} }] as const;
    const d = detector(
      new Map([off("AUTH-004"), off("AUTH-005"), off("AUTH-006"), off("RATE-002")]),
    );
    await feed(
      d,
      times(6, () => fail({ ip: "203.0.113.200" })),
    );
    expect(
      ids(
        await judge(
          d,
          ev({
            type: "auth.login.success",
            ip: "203.0.113.200",
            identifierHash: "s",
            country: "GB",
            ts: tick(),
          }),
        ),
      ),
    ).toEqual([]);
  });
});

describe("window store", () => {
  test("bounded in keys and in entries per key", () => {
    const w = new WindowStore();
    for (let i = 0; i < 20_010; i++) w.add(`k${i}`, { ts: 1, n: 1 }, 1000);
    expect(w.size).toBe(20_000);
    for (let i = 0; i < 2_100; i++) w.add("busy", { ts: 2, n: 1 }, 1000);
    expect(w.peek("busy", 2, 1000)).toHaveLength(2_000);
    expect(w.peek("busy", 5000, 1000)).toHaveLength(0);
  });
});
