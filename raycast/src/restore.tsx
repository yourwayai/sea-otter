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
import { useMemo } from "react";
import { PreviewOutput } from "./components/PreviewOutput";
import { buildRollbackArgs, listSessions, rollbackSession } from "./lib/cli";
import { formatBytes, formatDate, pendingItems, sessionStatusMeta, shortenPath } from "./lib/format";
import type { CleanSession } from "./lib/types";

type Revalidate = () => Promise<void> | void;

export default function RestoreCommand() {
  const { data, isLoading, error, revalidate } = useCachedPromise(listSessions, [], { keepPreviousData: true });

  const sessions = useMemo(() => {
    const list = [...(data ?? [])];
    return list.sort((a, b) => (b.created_at || "").localeCompare(a.created_at || ""));
  }, [data]);

  if (error) {
    return (
      <List>
        <List.EmptyView
          icon={{ source: Icon.Warning, tintColor: Color.Red }}
          title="Could not load cleanup sessions"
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
      navigationTitle={`Sea-Otter · ${sessions.length} cleanup session(s)`}
      searchBarPlaceholder="Search cleanup sessions…"
    >
      {sessions.length === 0 && !isLoading ? (
        <List.EmptyView
          icon="🗑️"
          title="No cleanup sessions yet"
          description='Every clean run from "Scan AI Tools" creates a quarantine session here so you can restore it losslessly.'
          actions={
            <ActionPanel>
              <Action title="Refresh" icon={Icon.ArrowClockwise} onAction={() => revalidate()} />
              <Action title="Open Extension Preferences" icon={Icon.Gear} onAction={openExtensionPreferences} />
            </ActionPanel>
          }
        />
      ) : null}

      {sessions.map((session) => (
        <SessionItem key={session.session_id} session={session} revalidate={revalidate} />
      ))}
    </List>
  );
}

function SessionItem({ session, revalidate }: { session: CleanSession; revalidate: Revalidate }) {
  const meta = sessionStatusMeta(session);
  const pending = pendingItems(session);
  const parts = [formatDate(session.created_at), `${session.items.length} item(s)`];
  if (pending.length !== session.items.length) {
    parts.push(`${pending.length} pending`);
  }

  const accessories: List.Item.Accessory[] = [];
  if (session.total_reclaimed_bytes > 0) {
    accessories.push({ text: formatBytes(session.total_reclaimed_bytes), tooltip: "Quarantined size" });
  }
  accessories.push({ tag: { value: meta.label, color: meta.color } });

  return (
    <List.Item
      title={session.session_id}
      subtitle={parts.join(" · ")}
      icon={{ source: meta.icon, tintColor: meta.color }}
      keywords={[
        session.session_id,
        session.status,
        ...session.items.map((item) => item.app_name ?? "").filter(Boolean),
      ]}
      accessories={accessories}
      actions={
        <ActionPanel>
          <SessionActions session={session} revalidate={revalidate} />
        </ActionPanel>
      }
    />
  );
}

function SessionActions({ session, revalidate }: { session: CleanSession; revalidate: Revalidate }) {
  const { push } = useNavigation();
  const pending = pendingItems(session);
  const canRestore = pending.length > 0 && !session.missing_manifest;

  async function handleRestore() {
    if (!canRestore) {
      return;
    }
    const confirmed = await confirmAlert({
      title: `Restore ${pending.length} item(s)?`,
      message: `Files from session ${session.session_id} will be moved back to their original paths.\n\nIf something already exists at an original path, sea-otter skips that item instead of overwriting it.`,
      primaryAction: { title: "Restore", style: Alert.ActionStyle.Default },
      dismissAction: { title: "Cancel", style: Alert.ActionStyle.Cancel },
    });
    if (!confirmed) {
      return;
    }

    const toast = await showToast({ style: Toast.Style.Animated, title: `Restoring ${session.session_id}…` });
    try {
      const report = await rollbackSession(session.session_id, false);
      if (!report.success) {
        toast.style = Toast.Style.Failure;
        toast.title = "Restore finished with issues";
        toast.message = report.error || `${report.failed_count ?? 0} item(s) could not be restored`;
      } else {
        toast.style = Toast.Style.Success;
        toast.title = `Restored ${report.restored_count ?? 0} item(s)`;
        if (report.restored_bytes) {
          toast.message = formatBytes(report.restored_bytes);
        }
      }
    } catch (caught) {
      await showFailureToast(caught, { title: "Restore failed" });
    } finally {
      await revalidate();
    }
  }

  return (
    <>
      {canRestore ? (
        <Action
          title="Restore Session"
          icon={{ source: Icon.ArrowCounterClockwise, tintColor: Color.Green }}
          onAction={handleRestore}
        />
      ) : null}
      <Action
        title="Preview Restore (Dry Run)"
        icon={Icon.Eye}
        onAction={() =>
          push(
            <PreviewOutput
              navigationTitle={`Dry Run · ${session.session_id}`}
              args={buildRollbackArgs(session.session_id, true)}
              note="Dry run only — nothing was restored."
            />,
          )
        }
      />
      <Action
        title="View Session Items"
        icon={Icon.Document}
        shortcut={{ modifiers: ["cmd"], key: "i" }}
        onAction={() => push(<SessionDetail session={session} revalidate={revalidate} />)}
      />
      <ActionPanel.Section>
        <Action.ShowInFinder
          title="Show Quarantine Folder in Finder"
          path={session.quarantine_dir}
          shortcut={{ modifiers: ["cmd", "shift"], key: "f" }}
        />
        <Action.CopyToClipboard title="Copy Session ID" content={session.session_id} />
        <Action.CopyToClipboard
          title="Copy Rollback Command"
          icon={Icon.Terminal}
          content={`sea-otter rollback ${session.session_id}`}
          shortcut={Keyboard.Shortcut.Common.Copy}
        />
        <Action title="Refresh" icon={Icon.ArrowClockwise} onAction={() => revalidate()} shortcut={Keyboard.Shortcut.Common.Refresh} />
        <Action title="Open Extension Preferences" icon={Icon.Gear} onAction={openExtensionPreferences} />
      </ActionPanel.Section>
    </>
  );
}

function escapeCell(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\n/g, " ");
}

function SessionDetail({ session, revalidate }: { session: CleanSession; revalidate: Revalidate }) {
  const meta = sessionStatusMeta(session);
  const pending = pendingItems(session);
  const rows = session.items.map((item) => {
    const state = item.rolled_back ? "Yes" : "No";
    const original = item.original_path ? `\`${shortenPath(item.original_path)}\`` : "_unknown_";
    return `| ${state} | ${formatBytes(item.size_bytes)} | ${escapeCell(original)} | ${escapeCell(item.name)} |`;
  });

  const markdown = [
    `# ${session.session_id}`,
    "",
    `- **Status:** ${meta.label}`,
    `- **Created:** ${formatDate(session.created_at)}`,
    `- **Items:** ${session.items.length} (${pending.length} pending restore)`,
    `- **Quarantined size:** ${formatBytes(session.total_reclaimed_bytes)}`,
    `- **Quarantine folder:** \`${shortenPath(session.quarantine_dir)}\``,
    session.missing_manifest
      ? "\n> ⚠️ This session has no manifest, so original paths are unknown and automatic restore is unavailable. Move the files below back manually."
      : "",
    "",
    "## Items",
    "",
    "| Restored | Size | Original path | Name |",
    "| --- | --- | --- | --- |",
    ...rows,
  ]
    .filter((line, index) => line !== "" || index > 0)
    .join("\n");

  return (
    <Detail
      navigationTitle={session.session_id}
      markdown={markdown}
      actions={
        <ActionPanel>
          <SessionActions session={session} revalidate={revalidate} />
        </ActionPanel>
      }
    />
  );
}
