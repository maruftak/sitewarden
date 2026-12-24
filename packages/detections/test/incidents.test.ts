import { describe, expect, test } from "vitest";
import {
  describeIncident,
  fill,
  networkLabel,
  primaryRule,
  riskScore,
  severityForScore,
  techniquesInOrder,
  type IncidentSnapshot,
} from "../src/incidents.ts";

const snap = (over: Partial<IncidentSnapshot> = {}): IncidentSnapshot => ({
  attackerKey: "203.0.113.7",
  rules: { "AUTH-002": 412 },
  severities: { "AUTH-002": "high" },
  facts: {
    "AUTH-002": {
      count: 412,
      distinct: 87,
      ip: "203.0.113.7",
      network: "hosting provider",
      window: "10 minutes",
    },
  },
  eventCount: 412,
  accounts: 87,
  ips: 1,
  possibleSuccess: false,
  targetsLoginOrAdmin: true,
  ip: "203.0.113.7",
  country: "NL",
  asn: 14061,
  hosting: true,
  tor: false,
  ...over,
});

describe("risk score (SPEC §9.4)", () => {
  test("base severity plus modifiers, capped at 100", () => {
    expect(riskScore(snap())).toBe(60 + 10 + 10);
    expect(riskScore(snap({ possibleSuccess: true, reputation: 90, otherSites: 3 }))).toBe(100);
    expect(
      riskScore(
        snap({ severities: { "WEB-008": "low" }, hosting: false, targetsLoginOrAdmin: false }),
      ),
    ).toBe(15);
    expect(riskScore(snap({ severities: {}, hosting: false, targetsLoginOrAdmin: false }))).toBe(0);
  });

  test.each([
    [0, "low"],
    [24, "low"],
    [25, "medium"],
    [50, "high"],
    [75, "critical"],
    [100, "critical"],
  ])("score %i is %s", (score, severity) => {
    expect(severityForScore(score)).toBe(severity);
  });
});

test("techniques run reconnaissance, attempts, then possible access", () => {
  expect(techniquesInOrder(["AUTH-004", "WEB-001", "WEB-009", "WEB-001", "XYZ"])).toEqual([
    "WEB-009",
    "WEB-001",
    "XYZ",
    "AUTH-004",
  ]);
});

test("primary rule: most severe, then furthest along", () => {
  expect(
    primaryRule(
      snap({
        rules: { "WEB-009": 1, "AUTH-004": 1 },
        severities: { "WEB-009": "medium", "AUTH-004": "critical" },
      }),
    ),
  ).toBe("AUTH-004");
  expect(
    primaryRule(
      snap({
        rules: { "WEB-001": 1, "WEB-007": 1 },
        severities: { "WEB-001": "high", "WEB-007": "high" },
      }),
    ),
  ).toBe("WEB-001");
  expect(primaryRule(snap({ rules: {}, severities: {} }))).toBe("");
});

test("templates fill known facts and mark unknown ones", () => {
  expect(fill("{{count}} from {{ip}} via {{nope}}", { count: 3, ip: "1.2.3.4" })).toBe(
    "3 from 1.2.3.4 via unknown",
  );
});

test("network labels", () => {
  expect(networkLabel({ tor: true, hosting: true })).toBe("Tor exit node");
  expect(networkLabel({ tor: false, hosting: false, asn: 2856 })).toBe("AS2856");
  expect(networkLabel({ tor: false, hosting: false })).toBe("unknown network");
});

describe("describeIncident", () => {
  test("the SPEC's own example title", () => {
    expect(describeIncident(snap()).title).toBe(
      "Credential stuffing from 203.0.113.7 (hosting provider, Netherlands) — 412 attempts on 87 accounts",
    );
  });

  test("summaries, actions and score", () => {
    const d = describeIncident(
      snap({
        rules: { "WEB-009": 3, "AUTH-002": 412, "AUTH-004": 1 },
        severities: { "WEB-009": "medium", "AUTH-002": "high", "AUTH-004": "critical" },
        facts: {
          "AUTH-004": { account: "a***", ip: "203.0.113.7", failures: 412, window: "30 minutes" },
        },
        possibleSuccess: true,
        otherSites: 4,
      }),
    );
    expect(d.techniques).toEqual(["WEB-009", "AUTH-002", "AUTH-004"]);
    expect(d.title.startsWith("Login success after failures from 203.0.113.7")).toBe(true);
    expect(d.summarySimple).toContain("It may have worked");
    expect(d.summarySimple).toContain("credential stuffing");
    expect(d.summarySimple).toContain("4 other websites");
    expect(d.summaryExpert).toContain("AUTH-004: Successful login for a***");
    expect(d.summaryExpert).toContain("WEB-009: User agent of unknown");
    expect(d.actions[0]).toBe("Reset this account's password now");
    expect(d.actions.length).toBeLessThanOrEqual(5);
    expect(d).toMatchObject({ riskScore: 100, severity: "critical" });
  });

  test("after a break-in the first steps close the door, whatever else happened", () => {
    const d = describeIncident(
      snap({
        rules: { "AUTH-001": 1, "AUTH-004": 1, "AUTH-009": 1, "ADMIN-001": 2 },
        severities: {
          "AUTH-001": "high",
          "AUTH-004": "critical",
          "AUTH-009": "high",
          "ADMIN-001": "medium",
        },
        possibleSuccess: true,
      }),
    );
    expect(d.actions).toEqual([
      "Reset this account's password now",
      "Sign the account out everywhere",
      "Turn on two-factor sign-in",
      expect.stringContaining("admin rights"),
      expect.stringContaining("plugin or theme"),
    ]);
  });

  test("the same advice isn't given twice in other words", () => {
    const d = describeIncident(
      snap({
        rules: { "AUTH-001": 1, "AUTH-010": 1, "WEB-009": 1 },
        severities: { "AUTH-001": "high", "AUTH-010": "high", "WEB-009": "medium" },
      }),
    );
    expect(d.actions.filter((a) => a.startsWith("Turn on two-factor"))).toHaveLength(1);
    expect(d.actions.filter((a) => a === "Block this address")).toHaveLength(1);
  });

  test("site-wide and account-keyed titles", () => {
    const site = describeIncident(
      snap({
        attackerKey: "site",
        rules: { "AUTH-003": 60 },
        severities: { "AUTH-003": "high" },
        eventCount: 60,
        ips: 6,
        ip: undefined,
      }),
    );
    expect(site.title).toBe("Password spraying — 60 attempts from 6 addresses");
    const account = describeIncident(
      snap({
        attackerKey: "account:abc",
        ip: undefined,
        accounts: 1,
        rules: { "AUTH-001": 10 },
        severities: { "AUTH-001": "high" },
        eventCount: 10,
      }),
    );
    expect(account.title).toBe("Brute force on one account from one account, abc — 10 attempts");
    const single = describeIncident(
      snap({ eventCount: 1, accounts: 1, country: undefined, hosting: false, asn: undefined }),
    );
    expect(single.title).toBe("Credential stuffing from 203.0.113.7 (unknown network) — 1 attempt");
  });
});
