import { Color, Icon } from "@raycast/api";
import { homedir } from "node:os";
import type { ScanMode } from "./cli";
import type { CleanSession, Target, ToolReport } from "./types";

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  const units = ["B", "KB", "MB", "GB", "TB"];
  const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  if (exponent === 0) {
    return `${bytes} B`;
  }
  const value = bytes / Math.pow(1024, exponent);
  return `${value.toFixed(value >= 100 ? 0 : value >= 10 ? 1 : 2)} ${units[exponent]}`;
}

export function shortenPath(path: string): string {
  const home = homedir();
  return path.startsWith(home) ? `~${path.slice(home.length)}` : path;
}

export function baseName(path: string): string {
  const trimmed = path.replace(/\/+$/, "");
  const index = trimmed.lastIndexOf("/");
  return index >= 0 ? trimmed.slice(index + 1) || trimmed : trimmed;
}

export function parentDir(path: string): string {
  const trimmed = path.replace(/\/+$/, "");
  const index = trimmed.lastIndexOf("/");
  return index > 0 ? shortenPath(trimmed.slice(0, index)) : trimmed;
}

export function formatDate(iso: string): string {
  if (!iso) {
    return "Unknown date";
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso.replace("T", " ").replace(/\.[0-9]+.*$/, "");
  }
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export interface RiskMeta {
  label: string;
  tag: string;
  color: Color;
  icon: Icon;
}

export const RISK_META: Record<string, RiskMeta> = {
  L1_SAFE: { label: "L1 · Zero-impact junk", tag: "L1 safe", color: Color.Green, icon: Icon.CheckCircle },
  L2_ORPHAN: { label: "L2 · Orphaned app leftovers", tag: "L2 orphan", color: Color.Yellow, icon: Icon.Warning },
  L3_IN_USE: { label: "L3 · In-use slimming (confirm)", tag: "L3 in-use", color: Color.Orange, icon: Icon.ExclamationMark },
  L4_DANGER: { label: "L4 · Protected system redline", tag: "L4 protected", color: Color.Red, icon: Icon.Lock },
};

export const UNKNOWN_RISK: RiskMeta = {
  label: "Unknown risk level",
  tag: "unknown",
  color: Color.SecondaryText,
  icon: Icon.Circle,
};

export function riskMeta(level: string): RiskMeta {
  return RISK_META[level] ?? { ...UNKNOWN_RISK, tag: level || UNKNOWN_RISK.tag, label: level || UNKNOWN_RISK.label };
}

export interface StatusMeta {
  label: string;
  tag: string;
  color: Color;
  icon: Icon;
}

export const STATUS_META: Record<string, StatusMeta> = {
  running: { label: "Running · protected", tag: "running", color: Color.Blue, icon: Icon.Play },
  installed: { label: "Installed", tag: "installed", color: Color.Green, icon: Icon.CheckCircle },
  orphaned: { label: "Orphaned", tag: "orphaned", color: Color.Orange, icon: Icon.Warning },
  clean: { label: "Clean", tag: "clean", color: Color.SecondaryText, icon: Icon.Circle },
};

export function statusMeta(status: string): StatusMeta {
  return (
    STATUS_META[status] ?? {
      label: status || "Unknown",
      tag: status || "unknown",
      color: Color.SecondaryText,
      icon: Icon.Circle,
    }
  );
}

export const CATEGORY_LABELS: Record<string, string> = {
  caches: "Cache",
  preferences: "Preferences",
  credentials: "Credentials",
  ai_models: "AI model",
  data_and_history: "Data & history",
  configs: "Config",
  binaries_and_scripts: "Binaries",
  ghost: "Ghost directory",
  skeleton: "Skeleton directory",
  locks: "Dead lock",
  temp_images: "Scattered file",
};

export function categoryLabel(category: string): string {
  return CATEGORY_LABELS[category] ?? category.replace(/_/g, " ");
}

export interface TargetTag {
  text: string;
  color?: Color;
}

export function targetTags(target: Target): TargetTag[] {
  const risk = riskMeta(target.risk_level);
  const tags: TargetTag[] = [{ text: risk.tag, color: risk.color }];

  if (target.contains_secrets) {
    tags.push({ text: `secrets · ${target.secret_severity ?? "detected"}`, color: Color.Red });
  }
  if (target.is_model_weight) {
    tags.push({ text: target.model_name ? `model · ${target.model_name}` : "model weight", color: Color.Purple });
  }
  if (target.prunable && !target.is_model_weight) {
    tags.push({ text: "prunable", color: Color.Magenta });
  }
  if (target.ghost_type) {
    tags.push({ text: `ghost · ${target.ghost_type}`, color: Color.Yellow });
  }
  if (target.channel_name) {
    const inactive = target.inactive_days != null ? ` · ${target.inactive_days}d idle` : "";
    tags.push({ text: `${target.channel_name}${inactive}`, color: Color.Blue });
  }
  if (target.association_tier) {
    tags.push({ text: `association ${target.association_tier}`, color: Color.Blue });
  }
  if (!target.is_safe) {
    tags.push({ text: "protected", color: Color.Red });
  } else if (target.default_selected && !target.contains_secrets) {
    tags.push({ text: "default", color: Color.Green });
  }
  return tags;
}

export const MODE_CLEAN_ACTIONS: Record<ScanMode, { label: string; verb: string }> = {
  all: { label: "Clean Safe Leftovers", verb: "clean" },
  models: { label: "Clean Local AI Models", verb: "slim" },
  slim: { label: "Slim Clean (Keep Core Data)", verb: "slim" },
  ghosts: { label: "Clean Ghosts & Scattered Files", verb: "clean" },
  channels: { label: "Clean Inactive Channels", verb: "clean" },
  associations: { label: "Clean Orphaned Associations", verb: "clean" },
  secrets: { label: "Clean Secret-Bearing Targets", verb: "clean" },
};

export function sessionStatusMeta(session: CleanSession): { label: string; color: Color; icon: Icon } {
  if (session.missing_manifest) {
    return { label: "Interrupted · no manifest", color: Color.Red, icon: Icon.Warning };
  }
  switch (session.status) {
    case "rolled_back":
      return { label: "Restored", color: Color.SecondaryText, icon: Icon.CheckCircle };
    case "partial":
      return { label: "Partially restored", color: Color.Yellow, icon: Icon.Warning };
    case "interrupted":
      return { label: "Interrupted · restorable", color: Color.Orange, icon: Icon.Warning };
    default:
      return { label: "Restorable", color: Color.Green, icon: Icon.ArrowCounterClockwise };
  }
}

export function pendingItems(session: CleanSession) {
  return session.items.filter((item) => !item.rolled_back);
}

export function countByStatus(reports: ToolReport[], status: string): ToolReport[] {
  return reports.filter((report) => report.status === status && report.targets.length > 0);
}
