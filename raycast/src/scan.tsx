import {
  Action,
  ActionPanel,
  Alert,
  Color,
  confirmAlert,
  Detail,
  Icon,
  Keyboard,
  List,
  openExtensionPreferences,
  showToast,
  Toast,
  useNavigation,
} from "@raycast/api";
import { showFailureToast, useCachedPromise } from "@raycast/utils";
import { useMemo, useState } from "react";
import { PreviewOutput } from "./components/PreviewOutput";
import { buildCleanArgs, cleanTool, SCAN_MODES, scanTools, summarizeCliOutput, type ScanMode } from "./lib/cli";
import {
  baseName,
  categoryLabel,
  formatBytes,
  MODE_CLEAN_ACTIONS,
  parentDir,
  riskMeta,
  shortenPath,
  statusMeta,
  targetTags,
} from "./lib/format";
import { estimateCleanable, type CleanEstimate } from "./lib/selection";
import type { Target, ToolReport } from "./lib/types";

type Revalidate = () => Promise<void> | void;

export default function ScanCommand() {
  const [mode, setMode] = useState<ScanMode>("all");
  const { data, isLoading, error, revalidate } = useCachedPromise(scanTools, [mode], { keepPreviousData: true });

  const reports = useMemo(() => (data ?? []).filter((report) => report.targets.length > 0), [data]);
  const groups = useMemo(
    () => [
      {
        title: "Orphaned leftovers",
        icon: { source: Icon.Warning, tintColor: Color.Orange },
        reports: sortBySize(reports.filter((report) => report.status === "orphaned")),
      },
      {
        title: "Installed apps",
        icon: { source: Icon.CheckCircle, tintColor: Color.Green },
        reports: sortBySize(reports.filter((report) => report.status === "installed")),
      },
      {
        title: "Running apps (protected)",
        icon: { source: Icon.Play, tintColor: Color.Blue },
        reports: sortBySize(reports.filter((report) => report.status === "running")),
      },
      {
        title: "Other",
        icon: { source: Icon.Circle, tintColor: Color.SecondaryText },
        reports: sortBySize(
          reports.filter((report) => !["orphaned", "installed", "running"].includes(report.status)),
        ),
      },
    ],
    [reports],
  );

  const reclaimableBytes = useMemo(
    () => reports.reduce((sum, report) => sum + estimateCleanable(report, mode).bytes, 0),
    [reports, mode],
  );
  const modeTitle = SCAN_MODES.find((item) => item.value === mode)?.title ?? mode;

  if (error) {
    return (
      <List>
        <List.EmptyView
          icon={{ source: Icon.Warning, tintColor: Color.Red }}
          title="sea-otter could not run"
          description={error.message}
          actions={
            <ActionPanel>
              <Action title="Open Extension Preferences" icon={Icon.Gear} onAction={openExtensionPreferences} />
              <Action title="Retry" icon={Icon.ArrowClockwise} onAction={() => revalidate()} />
            </ActionPanel>
          }
        />
      </List>
    );
  }

  return (
    <List
      isLoading={isLoading}
      navigationTitle={
        mode === "secrets" ? "Sea-Otter · Secret Audit" : `Sea-Otter · ${formatBytes(reclaimableBytes)} reclaimable`
      }
      searchBarAccessory={
        <List.Dropdown tooltip="Scan Mode" value={mode} onChange={(value) => setMode(value as ScanMode)}>
          {SCAN_MODES.map((item) => (
            <List.Dropdown.Item key={item.value} value={item.value} title={item.title} />
          ))}
        </List.Dropdown>
      }
    >
      {reports.length === 0 && !isLoading ? (
        <List.EmptyView
          icon="🦦"
          title="No leftovers found"
          description={`Nothing matched the "${modeTitle}" scan.`}
          actions={
            <ActionPanel>
              <Action title="Scan Again" icon={Icon.ArrowClockwise} onAction={() => revalidate()} />
              <Action title="Open Extension Preferences" icon={Icon.Gear} onAction={openExtensionPreferences} />
            </ActionPanel>
          }
        />
      ) : null}

      {groups.map((group) =>
        group.reports.length > 0 ? (
          <List.Section
            key={group.title}
            title={`${group.title} · ${group.reports.length} tool(s) · ${formatBytes(
              group.reports.reduce((sum, report) => sum + report.total_size_bytes, 0),
            )}`}
          >
            {group.reports.map((report) => (
              <ToolItem key={report.id} report={report} mode={mode} revalidate={revalidate} />
            ))}
          </List.Section>
        ) : null,
      )}
    </List>
  );
}

function sortBySize(reports: ToolReport[]): ToolReport[] {
  return [...reports].sort((a, b) => b.total_size_bytes - a.total_size_bytes);
}

function ToolItem({ report, mode, revalidate }: { report: ToolReport; mode: ScanMode; revalidate: Revalidate }) {
  const meta = statusMeta(report.status);
  const subtitleParts = [`${report.targets.length} target(s)`];
  if (report.running_processes.length > 0) {
    subtitleParts.push(`protected: ${report.running_processes.slice(0, 2).join(", ")}`);
  } else {
    subtitleParts.push(meta.label);
  }
  if (report.secret_count > 0) {
    subtitleParts.push(`${report.secret_count} secret(s)`);
  }

  const accessories: List.Item.Accessory[] = [{ text: formatBytes(report.total_size_bytes), tooltip: "Total residual size" }];
  if (report.model_weight_size_bytes > 0) {
    accessories.push({ text: `🧠 ${formatBytes(report.model_weight_size_bytes)}`, tooltip: "Local AI model weights" });
  }
  accessories.push({ tag: { value: meta.tag, color: meta.color }, tooltip: meta.label });

  return (
    <List.Item
      title={report.name}
      subtitle={subtitleParts.join(" · ")}
      icon={{ source: meta.icon, tintColor: meta.color }}
      keywords={[report.id, report.vendor, report.category].filter(Boolean)}
      accessories={accessories}
      actions={
        <ActionPanel>
          <CleanActions report={report} mode={mode} revalidate={revalidate} showTargets />
          <ActionPanel.Section>
            {report.homepage ? <Action.OpenInBrowser title="Open Homepage" url={report.homepage} /> : null}
            <Action.CopyToClipboard title="Copy Tool ID" content={report.id} />
            <Action.CopyToClipboard
              title="Copy Report JSON"
              content={JSON.stringify(report, null, 2)}
              shortcut={{ modifiers: ["cmd", "shift"], key: "j" }}
            />
            <Action title="Refresh" icon={Icon.ArrowClockwise} onAction={() => revalidate()} shortcut={Keyboard.Shortcut.Common.Refresh} />
            <Action title="Open Extension Preferences" icon={Icon.Gear} onAction={openExtensionPreferences} />
          </ActionPanel.Section>
        </ActionPanel>
      }
    />
  );
}

function CleanActions({
  report,
  mode,
  revalidate,
  showTargets,
}: {
  report: ToolReport;
  mode: ScanMode;
  revalidate: Revalidate;
  showTargets?: boolean;
}) {
  const { push } = useNavigation();
  const estimate = useMemo(() => estimateCleanable(report, mode), [report, mode]);
  const cleanAction = MODE_CLEAN_ACTIONS[mode];
  const hasTargets = report.targets.length > 0;

  async function handleClean() {
    if (mode === "all" && estimate.count === 0) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Nothing to clean automatically",
        message:
          report.targets.length > 0
            ? `All ${report.targets.length} target(s) are L3 in-use, contain secrets, or are protected. Try the "Slim Candidates" or "Local AI Models" scan mode.`
            : "No targets found for this tool.",
      });
      return;
    }

    const confirmed = await confirmAlert({
      title: `${cleanAction.label}: ${report.name}?`,
      message: buildConfirmMessage(report, mode, estimate),
      primaryAction: { title: "Move to Trash", style: Alert.ActionStyle.Default },
      dismissAction: { title: "Cancel", style: Alert.ActionStyle.Cancel },
    });
    if (!confirmed) {
      return;
    }

    const toast = await showToast({ style: Toast.Style.Animated, title: `Cleaning ${report.name}…` });
    try {
      const result = await cleanTool(report.id, mode);
      if (result.exitCode !== 0) {
        toast.style = Toast.Style.Failure;
        toast.title = `Clean failed: ${report.name}`;
      } else {
        toast.style = Toast.Style.Success;
        toast.title = `Cleaned ${report.name}`;
      }
      toast.message = summarizeCliOutput(result);
    } catch (caught) {
      await showFailureToast(caught, { title: "Clean failed" });
    } finally {
      await revalidate();
    }
  }

  return (
    <>
      {hasTargets && mode !== "secrets" ? (
        <Action
          title={cleanAction.label}
          icon={{ source: Icon.Trash, tintColor: mode === "all" ? Color.PrimaryText : Color.Orange }}
          onAction={handleClean}
        />
      ) : null}
      {hasTargets ? (
        <Action
          title="Preview Clean (Dry Run)"
          icon={Icon.Eye}
          onAction={() =>
            push(
              <PreviewOutput
                navigationTitle={`Dry Run · ${report.name}`}
                args={buildCleanArgs(report.id, mode, true)}
                note="Dry run only — nothing on disk was changed."
              />,
            )
          }
        />
      ) : null}
      {hasTargets && showTargets ? (
        <Action
          title="View Targets"
          icon={Icon.Document}
          shortcut={{ modifiers: ["cmd"], key: "t" }}
          onAction={() => push(<TargetList report={report} mode={mode} revalidate={revalidate} />)}
        />
      ) : null}
    </>
  );
}

function buildConfirmMessage(report: ToolReport, mode: ScanMode, estimate: CleanEstimate): string {
  const lines = [`About ${estimate.count} item(s) (${formatBytes(estimate.bytes)}) will be moved to the macOS Trash.`];

  if (mode === "all") {
    lines.push("Only L1/L2 targets without secrets are included. L3 in-use targets and credential-bearing targets stay protected.");
  } else if (mode === "slim") {
    lines.push("Slim clean removes caches, large session attachments and vector stores while keeping core databases, prompts and credentials.");
  } else if (mode === "models") {
    lines.push("Local AI model weights and vector stores will be moved to the Trash; app configs and conversations are kept.");
  } else if (mode === "channels") {
    lines.push("Only inactive test/beta channel leftovers (Canary/Dev/Beta) are included.");
  }

  if (estimate.skippedL3 > 0 && !["models", "slim", "channels"].includes(mode)) {
    lines.push(`${estimate.skippedL3} L3 in-use target(s) (${formatBytes(estimate.skippedL3Bytes)}) stay protected in this mode.`);
  }
  if (estimate.skippedSecrets > 0) {
    lines.push(`${estimate.skippedSecrets} target(s) containing secrets are always skipped here.`);
  }
  lines.push('Everything can be restored from "Restore Cleanup Sessions" until the Trash is emptied.');
  return lines.join("\n\n");
}

function TargetList({ report, mode, revalidate }: { report: ToolReport; mode: ScanMode; revalidate: Revalidate }) {
  const targets = useMemo(() => [...report.targets].sort((a, b) => b.size_bytes - a.size_bytes), [report.targets]);

  return (
    <List navigationTitle={`${report.name} · ${targets.length} target(s)`}>
      {targets.map((target, index) => (
        <TargetItem key={`${target.path}-${index}`} report={report} target={target} mode={mode} revalidate={revalidate} />
      ))}
    </List>
  );
}

function TargetItem({
  report,
  target,
  mode,
  revalidate,
}: {
  report: ToolReport;
  target: Target;
  mode: ScanMode;
  revalidate: Revalidate;
}) {
  const { push } = useNavigation();
  const risk = riskMeta(target.risk_level);
  const tags = targetTags(target);

  const accessories: List.Item.Accessory[] = [{ text: formatBytes(target.size_bytes) }];
  for (const tag of tags) {
    if (tag.text.startsWith("model ·") || tag.text === "model weight") {
      accessories.push({ tag: { value: tag.text, color: tag.color } });
    } else if (tag.text === "protected") {
      accessories.push({ tag: { value: tag.text, color: tag.color } });
    } else if (tag.text === "default") {
      accessories.push({ tag: { value: tag.text, color: tag.color } });
    } else if (tag.text.startsWith("secrets")) {
      accessories.push({ tag: { value: tag.text, color: tag.color } });
    }
  }

  return (
    <List.Item
      title={baseName(target.path)}
      subtitle={parentDir(target.path)}
      icon={{ source: risk.icon, tintColor: risk.color }}
      keywords={[target.path, target.description, target.category, risk.label, target.model_name ?? ""].filter(Boolean)}
      accessories={accessories}
      actions={
        <ActionPanel>
          <Action.CopyToClipboard title="Copy Path" content={target.path} shortcut={Keyboard.Shortcut.Common.Copy} />
          <Action.ShowInFinder title="Show in Finder" path={target.path} shortcut={{ modifiers: ["cmd"], key: "f" }} />
          <Action
            title="View Target Details"
            icon={Icon.Info}
            onAction={() => push(<TargetDetail report={report} target={target} />)}
          />
          {target.description ? <Action.CopyToClipboard title="Copy Description" content={target.description} /> : null}
          <ActionPanel.Section title="Clean">
            <CleanActions report={report} mode={mode} revalidate={revalidate} />
          </ActionPanel.Section>
        </ActionPanel>
      }
    />
  );
}

function TargetDetail({ report, target }: { report: ToolReport; target: Target }) {
  const risk = riskMeta(target.risk_level);
  const tags = targetTags(target);
  const lines = [
    `# ${baseName(target.path)}`,
    `**${report.name}** · ${categoryLabel(target.category)} · ${formatBytes(target.size_bytes)}`,
    "",
    `**Risk:** ${risk.label}`,
    `**Path:** \`${shortenPath(target.path)}\``,
    "",
    target.description ? `> ${target.description}` : "",
    "",
    `- **Safety:** ${target.safety_reason || (target.is_safe ? "Allowed" : "Protected")}`,
    `- **Default selection:** ${target.default_selected ? "Yes" : "No"}`,
    `- **Tags:** ${tags.map((tag) => tag.text).join(", ")}`,
  ];

  if (target.model_name) {
    lines.push(`- **Model:** ${target.model_name}${target.model_format ? ` (${target.model_format})` : ""}`);
  }
  if (target.sub_target_of) {
    lines.push(`- **Sub-target of:** \`${shortenPath(target.sub_target_of)}\``);
  }
  if (target.ghost_type) {
    lines.push(`- **Ghost type:** ${target.ghost_type}`);
  }
  if (target.channel_name) {
    lines.push(`- **Channel:** ${target.channel_name}${target.inactive_days != null ? ` (inactive for ${target.inactive_days} days)` : ""}`);
  }
  if (target.association_tier) {
    lines.push(
      `- **Association:** tier ${target.association_tier}${target.association_method ? ` via ${target.association_method}` : ""}${
        target.associated_app ? ` → ${target.associated_app}` : ""
      }`,
    );
  }
  if (target.contains_secrets) {
    lines.push("", `## Secret findings (${target.secret_severity ?? "unknown"} severity)`, "");
    if (target.secret_findings.length > 0) {
      for (const finding of target.secret_findings.slice(0, 20)) {
        lines.push(`- ${finding}`);
      }
      if (target.secret_findings.length > 20) {
        lines.push(`- …and ${target.secret_findings.length - 20} more`);
      }
    } else {
      lines.push("- Credential-like content detected.");
    }
  }

  return (
    <Detail
      navigationTitle={baseName(target.path)}
      markdown={lines.join("\n")}
      actions={
        <ActionPanel>
          <Action.CopyToClipboard title="Copy Path" content={target.path} />
          <Action.ShowInFinder title="Show in Finder" path={target.path} />
          {target.description ? <Action.CopyToClipboard title="Copy Description" content={target.description} /> : null}
        </ActionPanel>
      }
    />
  );
}
