import { AI_CRAWLER_AGENTS } from "@soc/detections";

export interface CrawlerVerdict {
  agent: string;
  /** May it fetch the home page? */
  allowed: boolean;
  /** The user-agent group that decided it: the agent's own, or "*". */
  group: string;
}

interface Group {
  agents: string[];
  rules: { allow: boolean; path: string }[];
}

/** robots.txt groups, per the Robots Exclusion Protocol (RFC 9309). */
export function parseRobots(text: string): Group[] {
  const groups: Group[] = [];
  let current: Group | null = null;
  let lastWasAgent = false;
  for (const raw of text.slice(0, 500_000).split(/\r?\n/)) {
    const line = raw.replace(/#.*/, "").trim();
    const m = /^([A-Za-z-]+)\s*:\s*(.*)$/.exec(line);
    if (!m) continue;
    const key = (m[1] ?? "").toLowerCase();
    const value = (m[2] ?? "").trim();
    if (key === "user-agent") {
      if (!current || !lastWasAgent) {
        current = { agents: [], rules: [] };
        groups.push(current);
      }
      current.agents.push(value.toLowerCase());
      lastWasAgent = true;
    } else if ((key === "allow" || key === "disallow") && current) {
      // An empty Disallow allows everything; it adds no rule.
      if (value) current.rules.push({ allow: key === "allow", path: value });
      lastWasAgent = false;
    } else {
      lastWasAgent = false;
    }
  }
  return groups;
}

function matches(pattern: string, path: string): boolean {
  const anchored = pattern.endsWith("$");
  const body = (anchored ? pattern.slice(0, -1) : pattern)
    .split("*")
    .map((p) => p.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
    .join(".*");
  return new RegExp(`^${body}${anchored ? "$" : ""}`).test(path);
}

/** Longest matching rule wins; Allow wins a tie (RFC 9309 §2.2.2). */
export function allowed(group: Group | undefined, path: string): boolean {
  if (!group) return true;
  let best: { allow: boolean; length: number } | null = null;
  for (const r of group.rules) {
    if (!matches(r.path, path)) continue;
    if (!best || r.path.length > best.length || (r.path.length === best.length && r.allow)) {
      best = { allow: r.allow, length: r.path.length };
    }
  }
  return best?.allow ?? true;
}

/** Which AI crawlers a robots.txt lets read the home page. */
export function aiCrawlerVerdicts(robots: string, path = "/"): CrawlerVerdict[] {
  const groups = parseRobots(robots);
  const star = groups.find((g) => g.agents.includes("*"));
  return AI_CRAWLER_AGENTS.map((agent) => {
    const own = groups.find((g) => g.agents.includes(agent.toLowerCase()));
    const group = own ?? star;
    return { agent, allowed: allowed(group, path), group: own ? agent : star ? "*" : "none" };
  });
}
