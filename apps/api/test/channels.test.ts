import { describe, expect, test } from "vitest";
import { webhookSignature } from "@soc/notify";
import { call, me, net, owner, signIn, sql, sqlAll } from "./harness.ts";

type Owner = Awaited<ReturnType<typeof owner>>;

interface ChannelDto {
  id: string;
  type: string;
  name: string;
  target: string;
  minSeverity: string;
  digest: boolean;
  quietStart: number | null;
  quietEnd: number | null;
  timezone: string;
  enabled: boolean;
  verified: boolean;
}

const base = (o: Owner) => `/api/orgs/${o.orgId}/channels`;

async function create(o: Owner, body: Record<string, unknown>) {
  return call(base(o), { jar: o.jar, csrf: o.csrf, body });
}

/** The code from the most recent verification email. */
function lastMailCode(to: string): string {
  const mail = [...net.mail].reverse().find((m) => m.to === to);
  const code = mail?.subject.match(/(\d{6})$/)?.[1];
  if (!code) throw new Error(`no verification code mailed to ${to}`);
  return code;
}

async function emailChannel(o: Owner, to = `alerts+${Date.now()}@example.com`) {
  const res = await create(o, { type: "email", config: { to }, name: "Ops" });
  expect(res.status).toBe(201);
  const { channel } = (await res.json()) as { channel: ChannelDto };
  return { channel, to };
}

/** A public webhook receiver that records what it was sent. */
function receiver(url: string, status = 200) {
  const host = new URL(url).hostname;
  net.dns[host] = { A: ["93.184.216.34"] };
  const seen: { body: Record<string, unknown>; signature: string | null; raw: string }[] = [];
  net.http[url] = async (req) => {
    const raw = await req.text();
    seen.push({ body: JSON.parse(raw), signature: req.headers.get("x-sitewarden-signature"), raw });
    return new Response("ok", { status });
  };
  return seen;
}

describe("notification channels", () => {
  test("an email channel is verified with the mailed code, then tested", async () => {
    const o = await owner();
    const { channel, to } = await emailChannel(o);
    expect(channel).toMatchObject({
      type: "email",
      name: "Ops",
      target: to,
      verified: false,
      minSeverity: "high",
      digest: true,
      timezone: "UTC",
    });
    const code = lastMailCode(to);
    const mail = net.mail.find((m) => m.to === to);
    expect(mail?.text).toContain(`Your code is ${code}.`);

    // Not until verified.
    const early = await call(`${base(o)}/${channel.id}/test`, {
      jar: o.jar,
      csrf: o.csrf,
      body: {},
    });
    expect(early.status).toBe(409);

    const wrong = await call(`${base(o)}/${channel.id}/verify`, {
      jar: o.jar,
      csrf: o.csrf,
      body: { code: code === "000000" ? "111111" : "000000" },
    });
    expect(wrong.status).toBe(400);
    const ok = await call(`${base(o)}/${channel.id}/verify`, {
      jar: o.jar,
      csrf: o.csrf,
      body: { code },
    });
    expect(ok.status).toBe(200);
    // Idempotent once verified.
    const again = await call(`${base(o)}/${channel.id}/verify`, {
      jar: o.jar,
      csrf: o.csrf,
      body: { code: "123456" },
    });
    expect(again.status).toBe(200);

    const sent = net.mail.length;
    const tested = await call(`${base(o)}/${channel.id}/test`, {
      jar: o.jar,
      csrf: o.csrf,
      body: {},
    });
    expect(tested.status).toBe(200);
    expect(net.mail.slice(sent)).toEqual([
      expect.objectContaining({ to, subject: "Test alert: this channel works" }),
    ]);

    const list = await call(base(o), { jar: o.jar });
    const { channels } = (await list.json()) as { channels: ChannelDto[] };
    expect(channels).toEqual([expect.objectContaining({ id: channel.id, verified: true })]);

    const audit = await sqlAll<{ action: string }>(
      "SELECT action FROM audit_log WHERE org_id = ? AND target = ? ORDER BY ts",
      o.orgId,
      channel.id,
    );
    expect(audit.map((a) => a.action)).toEqual([
      "channel.create",
      "channel.verify",
      "channel.test",
    ]);
  });

  test("settings are stored sealed, never in the clear", async () => {
    const o = await owner();
    const { channel, to } = await emailChannel(o);
    const [row] = await sqlAll<{ config_encrypted: string; verify_code_hash: string }>(
      "SELECT config_encrypted, verify_code_hash FROM notification_channels WHERE id = ?",
      channel.id,
    );
    expect(row?.config_encrypted).toMatch(/^v1\./);
    expect(row?.config_encrypted).not.toContain(to);
    expect(row?.verify_code_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(row?.verify_code_hash).not.toContain(lastMailCode(to));
  });

  test("an expired code is refused and a resent one works", async () => {
    const o = await owner();
    const { channel, to } = await emailChannel(o);
    const first = lastMailCode(to);
    await sql("UPDATE notification_channels SET verify_expires_at = ? WHERE id = ?", 1, channel.id);
    const expired = await call(`${base(o)}/${channel.id}/verify`, {
      jar: o.jar,
      csrf: o.csrf,
      body: { code: first },
    });
    expect(expired.status).toBe(400);

    const resent = await call(`${base(o)}/${channel.id}/resend`, {
      jar: o.jar,
      csrf: o.csrf,
      body: {},
    });
    expect(resent.status).toBe(200);
    const second = lastMailCode(to);
    const ok = await call(`${base(o)}/${channel.id}/verify`, {
      jar: o.jar,
      csrf: o.csrf,
      body: { code: second },
    });
    expect(ok.status).toBe(200);
    const done = await call(`${base(o)}/${channel.id}/resend`, {
      jar: o.jar,
      csrf: o.csrf,
      body: {},
    });
    expect(done.status).toBe(409);
  });

  test("a webhook gets a one-time signing secret and signed requests", async () => {
    const o = await owner();
    const url = `https://hooks${Date.now()}.example.com/soc`;
    const seen = receiver(url);
    const res = await create(o, { type: "webhook", config: { url } });
    expect(res.status).toBe(201);
    const { channel, webhookSecret } = (await res.json()) as {
      channel: ChannelDto;
      webhookSecret: string;
    };
    expect(webhookSecret).toMatch(/^whsec_[A-Za-z0-9_-]{43}$/);
    expect(channel.target).toBe(new URL(url).hostname);

    const [hit] = seen;
    expect(hit?.body).toMatchObject({
      type: "channel.verify",
      code: expect.stringMatching(/^\d{6}$/),
    });
    const t = Number(hit?.signature?.match(/^t=(\d+),/)?.[1]);
    expect(hit?.signature).toBe(await webhookSignature(webhookSecret, t, hit?.raw ?? ""));

    // The secret is never shown again.
    const list = await call(base(o), { jar: o.jar });
    expect(await list.text()).not.toContain(webhookSecret);
  });

  test("unreachable or private targets are refused without saving anything", async () => {
    const o = await owner();
    receiver("https://down.example.com/hook", 500);
    const down = await create(o, {
      type: "webhook",
      config: { url: "https://down.example.com/hook" },
    });
    expect(down.status).toBe(400);
    expect(await down.json()).toEqual({
      error: "We couldn't reach that channel. Check it and try again.",
      code: "unreachable",
    });

    net.dns["internal.example.com"] = { A: ["10.0.0.7"] };
    const priv = await create(o, {
      type: "webhook",
      config: { url: "https://internal.example.com/x" },
    });
    expect(priv.status).toBe(400);

    const wrongHost = await create(o, {
      type: "slack",
      config: { url: "https://evil.example.com/services/T000/B000/xyz" },
    });
    expect(wrongHost.status).toBe(400);
    expect(((await wrongHost.json()) as { code: string }).code).toBe("invalid_input");

    const plainHttp = await create(o, { type: "webhook", config: { url: "http://example.com/x" } });
    expect(plainHttp.status).toBe(400);

    const count = await sqlAll<{ n: number }>(
      "SELECT count(*) AS n FROM notification_channels WHERE org_id = ?",
      o.orgId,
    );
    expect(count[0]?.n).toBe(0);
  });

  test("telegram, slack and discord deliver their verification codes", async () => {
    const o = await owner();
    const tg: string[] = [];
    net.http["https://api.telegram.org/bot123:test/sendMessage"] = async (req) => {
      tg.push(await req.text());
      return Response.json({ ok: true });
    };
    const tgRes = await create(o, { type: "telegram", config: { chatId: "-100123" } });
    expect(tgRes.status).toBe(201);
    expect(JSON.parse(tg[0] ?? "{}")).toMatchObject({ chat_id: "-100123" });

    const slackUrl = "https://hooks.slack.com/services/T000/B000/abc";
    const slack = receiver(slackUrl);
    expect((await create(o, { type: "slack", config: { url: slackUrl } })).status).toBe(201);
    expect(String(slack[0]?.body.text)).toMatch(/Your verification code: \d{6}/);

    const discordUrl = "https://discord.com/api/webhooks/1/abc";
    const discord = receiver(discordUrl);
    expect((await create(o, { type: "discord", config: { url: discordUrl } })).status).toBe(201);
    expect(discord[0]?.body).toMatchObject({ allowed_mentions: { parse: [] } });
  });

  test("routing settings update, with quiet hours set as a pair", async () => {
    const o = await owner();
    const { channel } = await emailChannel(o);
    const url = `${base(o)}/${channel.id}`;
    const half = await call(url, {
      method: "PATCH",
      jar: o.jar,
      csrf: o.csrf,
      body: { quietStart: 1320 },
    });
    expect(half.status).toBe(400);
    const badTz = await call(url, {
      method: "PATCH",
      jar: o.jar,
      csrf: o.csrf,
      body: { timezone: "Mars/Olympus" },
    });
    expect(badTz.status).toBe(400);
    const res = await call(url, {
      method: "PATCH",
      jar: o.jar,
      csrf: o.csrf,
      body: {
        quietStart: 1320,
        quietEnd: 420,
        timezone: "Europe/London",
        minSeverity: "critical",
        digest: false,
        enabled: false,
        name: "Night shift",
      },
    });
    expect(res.status).toBe(200);
    expect(((await res.json()) as { channel: ChannelDto }).channel).toMatchObject({
      quietStart: 1320,
      quietEnd: 420,
      timezone: "Europe/London",
      minSeverity: "critical",
      digest: false,
      enabled: false,
      name: "Night shift",
      verified: false,
    });
    const cleared = await call(url, {
      method: "PATCH",
      jar: o.jar,
      csrf: o.csrf,
      body: { quietStart: null, quietEnd: null },
    });
    expect(((await cleared.json()) as { channel: ChannelDto }).channel.quietStart).toBeNull();
    const empty = await call(url, { method: "PATCH", jar: o.jar, csrf: o.csrf, body: {} });
    expect(empty.status).toBe(200);
    // Verification state can't be patched in.
    const sneaky = await call(url, {
      method: "PATCH",
      jar: o.jar,
      csrf: o.csrf,
      body: { verifiedAt: Date.now() },
    });
    expect(sneaky.status).toBe(400);
  });

  test("delete removes the channel", async () => {
    const o = await owner();
    const { channel } = await emailChannel(o);
    const url = `${base(o)}/${channel.id}`;
    expect((await call(url, { method: "DELETE", jar: o.jar, csrf: o.csrf })).status).toBe(204);
    expect((await call(url, { method: "DELETE", jar: o.jar, csrf: o.csrf })).status).toBe(404);
    const missing = await call(url, { method: "PATCH", jar: o.jar, csrf: o.csrf, body: {} });
    expect(missing.status).toBe(404);
    const list = await call(base(o), { jar: o.jar });
    expect(((await list.json()) as { channels: unknown[] }).channels).toEqual([]);
  });

  test("a channel whose sealed settings are damaged is shown but not used", async () => {
    const o = await owner();
    const { channel } = await emailChannel(o);
    await sql(
      "UPDATE notification_channels SET config_encrypted = 'v1.AAAA', verified_at = 1 WHERE id = ?",
      channel.id,
    );
    const list = await call(base(o), { jar: o.jar });
    const { channels } = (await list.json()) as { channels: ChannelDto[] };
    expect(channels[0]?.target).toBe("unreadable");
    const tested = await call(`${base(o)}/${channel.id}/test`, {
      jar: o.jar,
      csrf: o.csrf,
      body: {},
    });
    expect(tested.status).toBe(409);
  });

  test("a workspace holds at most 10 channels", async () => {
    const o = await owner();
    for (let i = 0; i < 10; i += 1) await emailChannel(o, `cap${i}.${Date.now()}@example.com`);
    const res = await create(o, { type: "email", config: { to: "one-more@example.com" } });
    expect(res.status).toBe(409);
  });

  test("only owners and admins manage channels", async () => {
    const o = await owner();
    const { jar } = await signIn();
    const { user, csrfToken } = await me(jar);
    await sql(
      "INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, 'analyst', ?)",
      o.orgId,
      user.id,
      Date.now(),
    );
    expect((await call(base(o), { jar })).status).toBe(403);
    const res = await call(base(o), {
      jar,
      csrf: csrfToken,
      body: { type: "email", config: { to: "x@example.com" } },
    });
    expect(res.status).toBe(403);
  });
});
