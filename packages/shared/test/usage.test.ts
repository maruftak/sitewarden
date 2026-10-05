import { describe, expect, test, vi } from "vitest";
import { fetchUsage, usageLines, usageWarning } from "../src/usage.ts";

const reply = (body: unknown, status = 200) =>
  vi.fn(async () => Response.json(body, { status })) as unknown as typeof fetch;

describe("usage", () => {
  test("sums the day's D1 and Worker figures and asks with the token", async () => {
    const fetchFn = reply({
      data: {
        viewer: {
          accounts: [
            {
              d1AnalyticsAdaptiveGroups: [
                { sum: { rowsRead: 1_000, rowsWritten: 40_000 } },
                { sum: { rowsRead: 500, rowsWritten: 31_000 } },
              ],
              workersInvocationsAdaptive: [{ sum: { requests: 12_345 } }],
            },
          ],
        },
      },
    });
    const usage = await fetchUsage(
      { accountId: "acc", apiToken: "tok", fetch: fetchFn },
      "2026-10-05",
    );
    expect(usage).toEqual({
      day: "2026-10-05",
      d1RowsRead: 1_500,
      d1RowsWritten: 71_000,
      workersRequests: 12_345,
    });
    const [url, init] = vi.mocked(fetchFn).mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("https://api.cloudflare.com/client/v4/graphql");
    expect(new Headers(init.headers).get("authorization")).toBe("Bearer tok");
    expect(JSON.parse(String(init.body)).variables).toEqual({ account: "acc", day: "2026-10-05" });

    const lines = usageLines(usage);
    expect(lines.map((l) => [l.key, l.percent])).toEqual([
      ["d1RowsWritten", 71],
      ["d1RowsRead", 0],
      ["workersRequests", 12],
    ]);
    expect(usageWarning(lines)).toBe(70);
    expect(usageWarning(lines.map((l) => ({ ...l, percent: 95 })))).toBe(90);
    expect(usageWarning(lines.map((l) => ({ ...l, percent: 10 })))).toBeNull();
  });

  test("errors and odd answers", async () => {
    const opts = { accountId: "a", apiToken: "t" };
    await expect(fetchUsage({ ...opts, fetch: reply({}, 403) }, "2026-10-05")).rejects.toThrow(
      "(403)",
    );
    await expect(
      fetchUsage({ ...opts, fetch: reply({ errors: [{ message: "no" }] }) }, "2026-10-05"),
    ).rejects.toThrow("rejected");
    await expect(fetchUsage({ ...opts, fetch: reply({}) }, "yesterday")).rejects.toThrow(
      "invalid day",
    );
    expect(await fetchUsage({ ...opts, fetch: reply({ data: {} }) }, "2026-10-05")).toMatchObject({
      d1RowsWritten: 0,
      workersRequests: 0,
    });
  });
});
