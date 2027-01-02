import { Action, ActionPanel, Detail, Icon, Keyboard } from "@raycast/api";
import { usePromise } from "@raycast/utils";
import { runSeaOtter } from "../lib/cli";

interface PreviewOutputProps {
  navigationTitle: string;
  args: string[];
  note?: string;
}

function fence(text: string): string {
  const safe = text.replace(/~~~/g, "~ ~ ~");
  return ["~~~text", safe, "~~~"].join("\n");
}

/**
 * Runs a read-only sea-otter command (typically `--dry-run`) and renders its raw output.
 */
export function PreviewOutput({ navigationTitle, args, note }: PreviewOutputProps) {
  const { data, isLoading, error, revalidate } = usePromise(async (commandArgs: string[]) => {
    const result = await runSeaOtter(commandArgs, 240_000);
    const output = [result.stdout.trim(), result.stderr.trim()].filter(Boolean).join("\n\n");
    return { output, exitCode: result.exitCode };
  }, [args]);

  const markdown = error
    ? `### Preview failed\n\n${error.message}`
    : [
        note ? `> ${note}` : "",
        data?.output ? fence(data.output) : "_No output._",
        data && data.exitCode !== 0 ? `\n**Exit code:** ${data.exitCode}` : "",
      ]
        .filter(Boolean)
        .join("\n\n");

  return (
    <Detail
      isLoading={isLoading}
      navigationTitle={navigationTitle}
      markdown={markdown}
      actions={
        <ActionPanel>
          <Action.CopyToClipboard
            title="Copy Output"
            icon={Icon.CopyClipboard}
            content={data?.output ?? ""}
            shortcut={Keyboard.Shortcut.Common.Copy}
          />
          <Action title="Refresh" icon={Icon.ArrowClockwise} onAction={() => revalidate()} shortcut={Keyboard.Shortcut.Common.Refresh} />
          <Action.CopyToClipboard
            title="Copy Command"
            icon={Icon.Terminal}
            content={`sea-otter ${args.join(" ")}`}
            shortcut={{ modifiers: ["cmd", "shift"], key: "i" }}
          />
        </ActionPanel>
      }
    />
  );
}
