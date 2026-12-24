import { afterEach, describe, expect, test, vi } from "vitest";
import {
  alertKind,
  openChannel,
  channelAad,
  channelInput,
  decide,
  deliver,
  describeTarget,
  discordBody,
  inQuietHours,
  open,
  plainText,
  seal,
  SealError,
  slackBody,
  subject,
  telegramBody,
  webhookBody,
  webhookSignature,
  type Alert,
  type ChannelPolicy,
} from "../src/index.ts";

afterEach(() => vi.restoreAllMocks());

const KEY = "k".repeat(40);
const alert: Alert = {
  kind: "new",
  title: "Credential stuffing from 203.0.113.7 (hosting provider, Netherlands)",
  severity: "high",
  riskScore: 80,
  summary: "Someone is trying many passwords.",
  site: "shop.example",
  url: "https://app.example/o/1/sites/2/incidents/3",
  possibleSuccess: true,
  actions: ["Block this address", "Turn on two-factor sign-in"],
};

describe("sealed config", () => {
  test("round-trips, binds to its row, and rejects tampering", async () => {
    const aad = channelAad("org-a", "ch-1");
    const sealed = await seal(KEY, aad, '{"to":"a@b.example"}');
    expect(sealed.startsWith("v1.")).toBe(true);
    expect(sealed).not.toContain("a@b.example");
    expect(await open(KEY, aad, sealed)).toBe('{"to":"a@b.example"}');
    await expect(open(KEY, channelAad("org-b", "ch-1"), sealed)).rejects.toBeInstanceOf(SealError);
    await expect(open("x".repeat(40), aad, sealed)).rejects.toBeInstanceOf(SealError);
    await expect(open(KEY, aad, "v2.abc")).rejects.toThrow("Unknown sealed format");
    await expect(open(KEY, aad, `${sealed.slice(0, -2)}AA`)).rejects.toBeInstanceOf(SealError);
    expect(await seal(KEY, aad, "same")).not.toBe(await seal(KEY, aad, "same"));
    await expect(seal("short", aad, "x")).rejects.toThrow("at least 32");
  });
});

describe("stored channels", () => {
  test("open only under their own org and channel ids", async () => {
    const secret = "k".repeat(40);
    const sealed = await seal(secret, channelAad("org-1", "ch-1"), JSON.stringify({ to: "a@b.c" }));
    const row = { id: "ch-1", orgId: "org-1", type: "email" as const, configEncrypted: sealed };
    expect(await openChannel(secret, row)).toEqual({ type: "email", to: "a@b.c" });
    await expect(openChannel(secret, { ...row, orgId: "org-2" })).rejects.toThrow();
  });
});

describe("channel input", () => {
  test.each([
    ["email", { to: "ops@shop.example" }, true],
    ["email", { to: "nope" }, false],
    ["telegram", { chatId: "-1001234567" }, true],
    ["telegram", { chatId: "@channel" }, false],
    ["discord", { url: "https://discord.com/api/webhooks/1/abc" }, true],
    ["discord", { url: "https://evil.example/api/webhooks/1" }, false],
    ["slack", { url: "https://hooks.slack.com/services/T/B/x" }, true],
    ["slack", { url: "http://hooks.slack.com/services/T/B/x" }, false],
    ["webhook", { url: "https://hooks.example.com/in" }, true],
    ["webhook", { url: "https://u:p@hooks.example.com/in" }, false],
    ["webhook", { url: "https://hooks.example.com:8443/in" }, false],
    ["webhook", { url: "not a url" }, false],
  ] as const)("%s %o -> %s", (type, input, ok) => {
    expect(channelInput[type].safeParse(input).success).toBe(ok);
  });

  test("targets are described without secrets", () => {
    expect(
      describeTarget({
        type: "webhook",
        url: "https://hooks.example.com/secret-path",
        secret: "s",
      }),
    ).toBe("hooks.example.com");
    expect(describeTarget({ type: "email", to: "a@b.c" })).toBe("a@b.c");
    expect(describeTarget({ type: "telegram", chatId: "42" })).toBe("chat 42");
  });
});

describe("messages", () => {
  test("plain text with what happened and what to do", () => {
    expect(subject(alert)).toBe(
      "[High] Credential stuffing from 203.0.113.7 (hosting provider, Netherlands)",
    );
    expect(subject({ ...alert, kind: "escalated", severity: "critical" })).toMatch(
      /^\[Now Critical\]/,
    );
    const text = plainText({ ...alert, heldBack: true });
    expect(text).toContain("shop.example: Credential stuffing");
    expect(text).toContain("This may have worked");
    expect(text).toContain("- Block this address");
    expect(text).toContain("held back");
    expect(plainText({ ...alert, kind: "verify", code: "123456" })).toContain("123456");
    expect(subject({ ...alert, kind: "verify", code: "123456" })).toBe(
      "Your verification code: 123456",
    );
    expect(subject({ ...alert, kind: "test" })).toBe("Test alert: this channel works");
    expect(plainText({ ...alert, kind: "test" })).toContain(alert.url);
    expect(plainText({ ...alert, possibleSuccess: false, actions: [] })).not.toContain(
      "What to do",
    );
  });

  test("Slack and Discord can't be made to link or mention", () => {
    const evil = { ...alert, title: "<!channel> <https://evil|click> @everyone" };
    const slack = JSON.parse(slackBody(evil)) as { text: string };
    expect(slack.text).not.toMatch(/<[!h]/);
    const discord = JSON.parse(discordBody(evil)) as {
      content: string;
      allowed_mentions: { parse: unknown[] };
    };
    expect(discord.allowed_mentions.parse).toEqual([]);
    expect(discord.content).toContain("\\@everyone");
  });

  test("Telegram is plain text; webhooks are structured", () => {
    const tg = JSON.parse(telegramBody("42", alert)) as { chat_id: string; parse_mode?: string };
    expect(tg).toMatchObject({ chat_id: "42" });
    expect(tg.parse_mode).toBeUndefined();
    const wh = JSON.parse(webhookBody(alert, 0)) as {
      type: string;
      incident: { severity: string };
    };
    expect(wh).toMatchObject({ type: "incident.new", incident: { severity: "high" } });
    expect(JSON.parse(webhookBody({ ...alert, kind: "verify", code: "1" }, 0))).toMatchObject({
      type: "channel.verify",
      code: "1",
    });
    expect(JSON.parse(webhookBody({ ...alert, kind: "test" }, 0))).toMatchObject({
      type: "channel.test",
    });
  });
});

describe("site health and digests", () => {
  test("down, back up and certificate notices", () => {
    const down: Alert = {
      ...alert,
      kind: "down",
      title: "shop.example isn't responding",
      summary: "No answer within 10 seconds.",
    };
    expect(subject(down)).toBe("[Down] shop.example isn't responding");
    expect(subject({ ...down, kind: "up", title: "shop.example is back" })).toBe(
      "[Back up] shop.example is back",
    );
    expect(subject({ ...down, kind: "monitoring", title: "Quiet" })).toBe("[Monitoring] Quiet");
    expect(JSON.parse(webhookBody({ ...down, kind: "monitoring" }, 0))).toMatchObject({
      type: "site.monitoring",
      health: { title: down.title },
    });
    expect(subject({ ...down, kind: "certificate", title: "expires in 9 days" })).toBe(
      "[Certificate] expires in 9 days",
    );
    expect(plainText(down)).toContain("No answer within 10 seconds.");
    const hook = JSON.parse(webhookBody(down, 0)) as Record<string, unknown>;
    expect(hook).toMatchObject({ type: "site.down", health: { title: down.title } });
    expect(hook.incident).toBeUndefined();
  });

  test("a digest lists each incident with its link", () => {
    const digest: Alert = {
      ...alert,
      kind: "digest",
      url: "https://app.example/o/1/settings",
      items: [
        { title: "Scanner probing", severity: "medium", site: "shop.example", url: "https://x/1" },
        { title: "Login spray", severity: "medium", site: "blog.example", url: "https://x/2" },
      ],
    };
    expect(subject(digest)).toBe("Daily digest: 2 incidents to look at");
    expect(subject({ ...digest, items: [digest.items?.[0] as never] })).toBe(
      "Daily digest: 1 incident to look at",
    );
    expect(subject({ ...digest, items: undefined })).toBe("Daily digest: 0 incidents to look at");
    const text = plainText(digest);
    expect(text).toContain("- [Medium] shop.example: Scanner probing\n  https://x/1");
    expect(text).toContain("Change what goes into digests: https://app.example/o/1/settings");
    expect(plainText({ ...digest, items: undefined })).toContain("Medium-severity");
    expect(JSON.parse(webhookBody(digest, 0))).toMatchObject({
      type: "digest",
      items: digest.items,
    });
  });
});

describe("routing", () => {
  const policy: ChannelPolicy = {
    enabled: true,
    verifiedAt: 1,
    minSeverity: "high",
    digest: true,
    quietStart: null,
    quietEnd: null,
    timezone: "UTC",
  };
  const at = (h: number, m = 0) => Date.UTC(2030, 0, 1, h, m);

  test.each([
    ["critical", "send"],
    ["high", "send"],
    ["medium", "digest"],
    ["low", "skip"],
  ] as const)("%s -> %s by default", (sev, out) => {
    expect(decide(policy, sev, at(12))).toBe(out);
  });

  test("disabled, unverified and no-digest channels", () => {
    expect(decide({ ...policy, enabled: false }, "critical", 0)).toBe("skip");
    expect(decide({ ...policy, verifiedAt: null }, "critical", 0)).toBe("skip");
    expect(decide({ ...policy, digest: false }, "medium", 0)).toBe("skip");
    expect(decide({ ...policy, minSeverity: "medium" }, "medium", 0)).toBe("send");
  });

  test("quiet hours hold all but critical, including windows over midnight", () => {
    const night = { ...policy, quietStart: 22 * 60, quietEnd: 7 * 60 };
    expect(decide(night, "high", at(23))).toBe("quiet");
    expect(decide(night, "high", at(3))).toBe("quiet");
    expect(decide(night, "high", at(8))).toBe("send");
    expect(decide(night, "critical", at(3))).toBe("send");
    const lunch = { ...policy, quietStart: 12 * 60, quietEnd: 13 * 60 };
    expect(inQuietHours(at(12, 30), lunch)).toBe(true);
    expect(inQuietHours(at(13), lunch)).toBe(false);
    expect(inQuietHours(at(12), { ...lunch, quietEnd: 12 * 60 })).toBe(false);
  });

  test("quiet hours follow the channel's time zone", () => {
    const istanbul = { ...policy, quietStart: 0, quietEnd: 6 * 60, timezone: "Europe/Istanbul" };
    expect(inQuietHours(at(22), istanbul)).toBe(true); // 01:00 in Istanbul
    expect(inQuietHours(at(10), { ...istanbul, timezone: "Not/AZone" })).toBe(false);
  });

  test("one alert per incident plus one escalation", () => {
    expect(alertKind(true, "high", undefined, false)).toBe("new");
    expect(alertKind(true, "low", undefined, false)).toBeNull();
    expect(alertKind(false, "medium", undefined, false)).toBe("new");
    expect(alertKind(false, "critical", "high", false)).toBe("escalated");
    // Same severity, but it now looks like it worked: that's worth one more message.
    expect(alertKind(false, "critical", "critical", false, true)).toBe("escalated");
    expect(alertKind(false, "critical", "critical", true, true)).toBeNull();
    expect(alertKind(false, "critical", "critical", false, false)).toBeNull();
    expect(alertKind(false, "critical", "high", true)).toBeNull();
    expect(alertKind(false, "high", "high", false)).toBeNull();
  });
});

describe("delivery", () => {
  function fakeFetch(statuses: Record<string, number> = {}) {
    const calls: Request[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const req = new Request(input, init);
      calls.push(req);
      const url = new URL(req.url);
      if (url.hostname === "cloudflare-dns.com") {
        const name = url.searchParams.get("name") ?? "";
        const type = url.searchParams.get("type");
        const ip = name === "internal.example" ? "10.0.0.5" : "93.184.215.14";
        return Response.json({
          Status: 0,
          Answer: type === "A" ? [{ name, type: 1, data: ip }] : [],
        });
      }
      return new Response("ok", { status: statuses[url.hostname] ?? 200 });
    });
    return calls;
  }
  const deps = {
    mail: { transport: "sink" as const, from: "SOC <a@b.c>", sinkUrl: "https://mail.test/mail" },
    telegramToken: "123:abc",
    now: 1_700_000_000_000,
  };

  test("signed webhooks, verifiable by the receiver", async () => {
    const calls = fakeFetch();
    await deliver(
      { type: "webhook", url: "https://hooks.example.com/in", secret: "whsec" },
      alert,
      deps,
    );
    const req = calls.find((c) => c.url.startsWith("https://hooks.example.com"));
    const body = (await req?.text()) ?? "";
    expect(req?.headers.get("x-sitewarden-signature")).toBe(
      await webhookSignature("whsec", deps.now, body),
    );
  });

  test("webhooks to private addresses are refused", async () => {
    fakeFetch();
    await expect(
      deliver({ type: "webhook", url: "https://internal.example/x", secret: "s" }, alert, deps),
    ).rejects.toThrow("private");
  });

  test("email, Slack, Discord and Telegram", async () => {
    const calls = fakeFetch();
    await deliver({ type: "email", to: "ops@shop.example" }, alert, deps);
    await deliver({ type: "slack", url: "https://hooks.slack.com/services/T/B/x" }, alert, deps);
    await deliver({ type: "discord", url: "https://discord.com/api/webhooks/1/a" }, alert, deps);
    await deliver({ type: "telegram", chatId: "42" }, alert, deps);
    const hosts = calls
      .map((c) => new URL(c.url).hostname)
      .filter((h) => h !== "cloudflare-dns.com");
    expect(hosts).toEqual(["mail.test", "hooks.slack.com", "discord.com", "api.telegram.org"]);
  });

  test("a local Telegram API base is used when given (local runs only)", async () => {
    const calls = fakeFetch();
    await deliver({ type: "telegram", chatId: "42" }, alert, {
      ...deps,
      telegramApi: "http://127.0.0.1:8025/telegram/",
    });
    expect(calls.at(-1)?.url).toBe("http://127.0.0.1:8025/telegram/bot123:abc/sendMessage");
  });

  test("failures surface as errors", async () => {
    fakeFetch({ "hooks.slack.com": 404, "api.telegram.org": 403, "mail.test": 500 });
    await expect(
      deliver({ type: "slack", url: "https://hooks.slack.com/services/T/B/x" }, alert, deps),
    ).rejects.toThrow("(404)");
    await expect(deliver({ type: "telegram", chatId: "42" }, alert, deps)).rejects.toThrow("(403)");
    await expect(deliver({ type: "email", to: "a@b.c" }, alert, deps)).rejects.toThrow("(500)");
    await expect(
      deliver({ type: "telegram", chatId: "42" }, alert, { ...deps, telegramToken: undefined }),
    ).rejects.toThrow("isn't configured");
  });

  test("Resend transport", async () => {
    const calls = fakeFetch();
    await deliver({ type: "email", to: "a@b.c" }, alert, {
      ...deps,
      mail: { transport: "resend", from: "x", resendApiKey: "re_1" },
    });
    expect(calls[0]?.headers.get("authorization")).toBe("Bearer re_1");
  });
});
