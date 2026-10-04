import { RULES } from "@soc/detections";

/** Names, stages and mappings for display, from the same catalogue the engine uses. */
export const RULES_BRIEF: Readonly<
  Record<string, { name: string; stage: string; mitre: readonly string[] }>
> = Object.fromEntries(RULES.map((r) => [r.id, { name: r.name, stage: r.stage, mitre: r.mitre }]));
