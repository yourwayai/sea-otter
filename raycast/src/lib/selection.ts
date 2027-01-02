import type { ScanMode } from "./cli";
import type { Target, ToolReport } from "./types";

/**
 * Mirrors `select_clean_candidates` / `is_slim_target` in sea_otter/service.py
 * so confirmation dialogs can show an estimate before running the real CLI.
 * The CLI dry-run remains the source of truth.
 */

const GHOST_CATEGORIES = new Set(["ghost", "skeleton", "locks", "temp_images"]);
const L3_IMPLICIT_MODES = new Set<ScanMode>(["models", "slim", "channels"]);
const SLIM_BLOCKED_EXTENSIONS = [".sqlite", ".sqlite3", ".db", ".plist"];

export interface CleanEstimate {
  count: number;
  bytes: number;
  skippedL3: number;
  skippedL3Bytes: number;
  skippedSecrets: number;
}

function pathSegments(path: string): Set<string> {
  return new Set(
    path
      .replace(/\\/g, "/")
      .split("/")
      .filter(Boolean)
      .map((segment) => segment.toLowerCase()),
  );
}

export function isSlimTarget(target: Target): boolean {
  if (target.category === "credentials" || target.category === "configs" || target.contains_secrets) {
    return false;
  }
  const lowerPath = target.path.toLowerCase();
  if (SLIM_BLOCKED_EXTENSIONS.some((ext) => lowerPath.endsWith(ext))) {
    return false;
  }
  const segments = pathSegments(target.path);
  return (
    target.prunable ||
    target.is_model_weight ||
    target.category === "caches" ||
    target.category === "ai_models" ||
    segments.has("files") ||
    segments.has("knowledgebase") ||
    segments.has("indexeddb") ||
    segments.has("toolchain")
  );
}

export function matchesScanMode(target: Target, mode: ScanMode): boolean {
  switch (mode) {
    case "all":
      return true;
    case "models":
      return target.is_model_weight || target.category === "ai_models";
    case "slim":
      return isSlimTarget(target);
    case "ghosts":
      return target.ghost_type !== null || GHOST_CATEGORIES.has(target.category);
    case "channels":
      return target.channel_name !== null;
    case "associations":
      return target.association_tier !== null;
    case "secrets":
      return target.contains_secrets;
  }
}

function normalizePath(path: string): string {
  return path.length > 1 ? path.replace(/\/+$/, "") : path;
}

function dropNested<T extends { path: string }>(items: T[]): T[] {
  const paths = items.map((item) => normalizePath(item.path));
  return items.filter((_, index) => {
    const current = paths[index];
    return !paths.some((other, otherIndex) => otherIndex !== index && current.startsWith(`${other}/`));
  });
}

export function estimateCleanable(report: ToolReport, mode: ScanMode): CleanEstimate {
  const estimate: CleanEstimate = { count: 0, bytes: 0, skippedL3: 0, skippedL3Bytes: 0, skippedSecrets: 0 };
  if (mode === "secrets") {
    return estimate;
  }

  const includeL3 = L3_IMPLICIT_MODES.has(mode);
  const candidates: Target[] = [];

  for (const target of report.targets) {
    if (!matchesScanMode(target, mode)) {
      continue;
    }
    if (target.risk_level === "L4_DANGER" || !target.is_safe) {
      continue;
    }
    if (target.risk_level === "L3_IN_USE" && !includeL3) {
      estimate.skippedL3 += 1;
      estimate.skippedL3Bytes += target.size_bytes;
      continue;
    }
    if (target.contains_secrets) {
      estimate.skippedSecrets += 1;
      continue;
    }
    candidates.push(target);
  }

  const kept = dropNested(candidates);
  estimate.count = kept.length;
  estimate.bytes = kept.reduce((sum, target) => sum + target.size_bytes, 0);
  return estimate;
}
