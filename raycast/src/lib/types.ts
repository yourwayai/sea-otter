/** Shapes returned by `sea-otter ... --json` (CLI v1.0.x). */

export type RiskLevel = "L1_SAFE" | "L2_ORPHAN" | "L3_IN_USE" | "L4_DANGER";

export type ToolStatus = "running" | "installed" | "orphaned" | "clean" | string;

export interface Target {
  category: string;
  path: string;
  description: string;
  size_bytes: number;
  contains_secrets: boolean;
  secret_severity: string | null;
  secret_findings: string[];
  is_model_weight: boolean;
  model_name: string | null;
  model_format: string | null;
  prunable: boolean;
  sub_target_of: string | null;
  ghost_type: string | null;
  channel_name: string | null;
  inactive_days: number | null;
  association_tier: string | null;
  association_method: string | null;
  associated_app: string | null;
  associated_bundle_id: string | null;
  risk_level: RiskLevel | string;
  default_selected: boolean;
  is_safe: boolean;
  safety_reason: string;
}

export interface ToolReport {
  id: string;
  name: string;
  category: string;
  vendor: string;
  homepage: string;
  status: ToolStatus;
  total_size_bytes: number;
  safe_size_bytes: number;
  model_weight_size_bytes: number;
  secret_count: number;
  running_processes: string[];
  active_locks: string[];
  targets: Target[];
}

export interface SessionItem {
  name: string;
  app_name?: string;
  original_path: string;
  target_relative_path?: string;
  size_bytes: number;
  rolled_back?: boolean;
  risk_level?: string;
  state?: string;
}

export interface CleanSession {
  version?: number;
  session_id: string;
  created_at: string;
  quarantine_dir: string;
  manifest_path?: string;
  total_reclaimed_bytes: number;
  status: "active" | "rolled_back" | "partial" | "interrupted" | string;
  missing_manifest?: boolean;
  items: SessionItem[];
}

export interface RollbackItemResult {
  name: string;
  original_path: string;
  quarantine_path: string;
  size_bytes: number;
  success: boolean;
  skipped: boolean;
  message: string;
}

export interface RollbackReport {
  success: boolean;
  session_id?: string;
  quarantine_dir?: string;
  manifest_path?: string;
  is_dry_run?: boolean;
  restored_count?: number;
  restored_bytes?: number;
  failed_count?: number;
  results?: RollbackItemResult[];
  needs_confirmation?: boolean;
  pending_count?: number;
  error?: string;
}
