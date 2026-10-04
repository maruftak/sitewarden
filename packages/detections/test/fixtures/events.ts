import type { DetectionEvent } from "../../src/rules/types.ts";

export const CHROME =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";

let clock = 1_800_000_000_000;
export const tick = (ms = 1_000) => (clock += ms);
export const now = () => clock;

export function ev(over: Partial<DetectionEvent> = {}): DetectionEvent {
  return {
    ts: clock,
    source: "edge",
    type: "request",
    ip: "203.0.113.7",
    ua: CHROME,
    method: "GET",
    path: "/",
    status: 200,
    bot: "human",
    hosting: false,
    tor: false,
    count: 1,
    ...over,
  };
}

/** A request with a raw (URL-encoded) query, as it arrives from the edge connector. */
export const req = (path: string, query = "", over: Partial<DetectionEvent> = {}) =>
  ev({ path, query: query || undefined, ...over });
