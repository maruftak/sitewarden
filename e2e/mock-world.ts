/**
 * The "outside world" for offline E2E: mail sink, Turnstile siteverify and a
 * DNS-over-HTTPS resolver whose zones tests can set. Local runs only; the API
 * refuses these URL overrides when deployed (apps/api/src/env.ts).
 */
import { createServer, type IncomingMessage } from "node:http";

const PORT = Number(process.env.MOCK_PORT ?? 8025);
const mail: { to: string; subject: string; text: string }[] = [];
const telegram: { chat_id: string; text: string }[] = [];
const zones = new Map<string, Record<string, string[]>>();
const TYPES: Record<string, number> = { A: 1, AAAA: 28, TXT: 16 };

async function body(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  const raw = Buffer.concat(chunks).toString("utf8");
  return raw ? JSON.parse(raw) : {};
}

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://127.0.0.1:${PORT}`);
  const json = (status: number, data: unknown) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(data));
  };
  try {
    if (req.method === "POST" && url.pathname === "/mail") {
      mail.push((await body(req)) as (typeof mail)[number]);
      return json(202, {});
    }
    if (req.method === "GET" && url.pathname === "/mail/last") {
      const to = url.searchParams.get("to");
      const hit = [...mail].reverse().find((m) => m.to === to);
      return hit ? json(200, hit) : json(404, {});
    }
    if (req.method === "GET" && url.pathname === "/mail/all") {
      const to = url.searchParams.get("to");
      return json(
        200,
        mail.filter((m) => m.to === to),
      );
    }
    // Telegram Bot API stand-in (TELEGRAM_API_URL, refused when deployed).
    if (req.method === "POST" && /^\/telegram\/bot[^/]+\/sendMessage$/.test(url.pathname)) {
      telegram.push((await body(req)) as (typeof telegram)[number]);
      return json(200, { ok: true, result: {} });
    }
    if (req.method === "GET" && url.pathname === "/telegram/messages") {
      const chat = url.searchParams.get("chat_id");
      return json(
        200,
        telegram.filter((m) => String(m.chat_id) === chat),
      );
    }
    if (req.method === "POST" && url.pathname === "/siteverify") {
      const b = (await body(req)) as { response?: string };
      return json(200, { success: b.response === "pass" });
    }
    if (req.method === "POST" && url.pathname === "/zones") {
      const b = (await body(req)) as { name: string; records: Record<string, string[]> };
      zones.set(b.name, b.records);
      return json(200, {});
    }
    if (req.method === "GET" && url.pathname === "/dns-query") {
      const name = url.searchParams.get("name") ?? "";
      const type = url.searchParams.get("type") ?? "A";
      const zone = zones.get(name);
      if (!zone) return json(200, { Status: 3 });
      const answers = (zone[type] ?? []).map((data) => ({
        name,
        type: TYPES[type],
        data: type === "TXT" ? `"${data}"` : data,
      }));
      return json(200, { Status: 0, Answer: answers });
    }
    if (req.method === "GET" && url.pathname === "/inbox") {
      // Local dev convenience: newest mail first, as plain text (never HTML).
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
      const list = [...mail]
        .reverse()
        .map((m) => `To: ${m.to}\nSubject: ${m.subject}\n\n${m.text}`);
      res.end(
        list.length
          ? list.join("\n\n----------\n\n")
          : "No mail yet. Request a sign-in link first.",
      );
      return;
    }
    if (url.pathname === "/health") return json(200, { ok: true });
    json(404, {});
  } catch {
    json(400, {});
  }
}).listen(PORT, "127.0.0.1");
