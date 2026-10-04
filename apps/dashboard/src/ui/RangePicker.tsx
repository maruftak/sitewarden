import type { TrafficRange } from "@soc/shared";
import { Segmented } from "./Segmented.tsx";

export function RangePicker({
  value,
  onChange,
}: {
  value: TrafficRange;
  onChange: (r: TrafficRange) => void;
}) {
  return (
    <Segmented<TrafficRange>
      label="Time range"
      value={value}
      onChange={onChange}
      options={[
        { id: "24h", label: "24 hours" },
        { id: "7d", label: "7 days" },
        { id: "30d", label: "30 days" },
      ]}
    />
  );
}

/** Axis and tooltip labels sized to the range. */
export function rangeTimeFormatter(range: TrafficRange, timeZone?: string): (t: number) => string {
  const opts: Intl.DateTimeFormatOptions =
    range === "24h"
      ? { hour: "2-digit", minute: "2-digit", timeZone }
      : range === "7d"
        ? { weekday: "short", hour: "2-digit", timeZone }
        : { day: "numeric", month: "short", timeZone };
  const f = new Intl.DateTimeFormat("en-GB", opts);
  return (t) => f.format(t);
}
