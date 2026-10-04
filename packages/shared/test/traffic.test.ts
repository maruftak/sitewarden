import { expect, test } from "vitest";
import {
  aeColumn,
  BLOB_FIELDS,
  DOUBLE_FIELDS,
  fromDataPoint,
  toDataPoint,
  type TrafficFields,
} from "../src/traffic.ts";

const fields: TrafficFields = {
  source: "snippet",
  kind: "pageview",
  path: "/",
  country: "GB",
  asn: "2856",
  bot: "human",
  device: "desktop",
  statusClass: "",
  visitor: "abc",
  referrer: "news.example",
  method: "GET",
  botName: "",
  rules: "",
  count: 1,
  durationMs: 0,
  bytes: 0,
  status: 0,
};

test("data points round-trip and stay within Analytics Engine limits", () => {
  const p = toDataPoint("site-1", fields);
  expect(p.indexes).toEqual(["site-1"]);
  expect(p.blobs).toHaveLength(BLOB_FIELDS.length);
  expect(BLOB_FIELDS.length).toBeLessThanOrEqual(20);
  expect(DOUBLE_FIELDS.length).toBeLessThanOrEqual(20);
  expect(fromDataPoint(p)).toEqual(fields);
  expect(fromDataPoint({ indexes: ["s"], blobs: [], doubles: [] }).path).toBe("");
});

test("named fields map to fixed columns", () => {
  expect(aeColumn("source")).toBe("blob1");
  expect(aeColumn("rules")).toBe("blob13");
  expect(aeColumn("count")).toBe("double1");
  expect(aeColumn("status")).toBe("double4");
});
