import { DurableObject } from "cloudflare:workers";
import { FREE_TIER, GLOBAL_GUARD_RATIO } from "@soc/shared";
import type { Env } from "../env.ts";

export interface GuardState {
  day: string;
  rows: number;
}

/** Share of free-site events kept once the platform passes 80% of the daily write budget. */
export const GUARD_SAMPLING = 0.25;

/**
 * Platform-wide D1 write budget (SPEC §4): site monitors report the rows they
 * wrote; past 80% of the free daily limit every free site is sampled harder,
 * and the owner is told once a day (the jobs Worker sends the email).
 */
export class BudgetGuard extends DurableObject<Env> {
  private state: GuardState | null = null;

  async report(rows: number, now = Date.now()): Promise<{ factor: number; rows: number }> {
    const day = new Date(now).toISOString().slice(0, 10);
    this.state ??= (await this.ctx.storage.get<GuardState>("state")) ?? { day, rows: 0 };
    if (this.state.day !== day) this.state = { day, rows: 0 };
    const before = this.state.rows;
    this.state.rows += Math.max(0, Math.round(rows));
    await this.ctx.storage.put("state", this.state);
    const limit = FREE_TIER.d1RowsWrittenPerDay * GLOBAL_GUARD_RATIO;
    if (before < limit && this.state.rows >= limit) {
      // One KV write per day: the jobs Worker reads it and emails the owner.
      await this.env.INTEL.put(`budget:${day}`, String(this.state.rows), {
        expirationTtl: 3 * 86_400,
      });
    }
    return { factor: this.state.rows >= limit ? GUARD_SAMPLING : 1, rows: this.state.rows };
  }
}
