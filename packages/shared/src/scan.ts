export type ScanGrade = "A" | "B" | "C" | "D" | "F";

/** A security scan's grade from its 0-100 score (SPEC §10). */
export function scanGrade(score: number): ScanGrade {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}
