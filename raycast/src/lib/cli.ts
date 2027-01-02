import { execFile } from "node:child_process";
import { access, constants } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { getPreferenceValues } from "@raycast/api";
import type { CleanSession, RollbackReport, ToolReport } from "./types";

export type ScanMode = "all" | "models" | "slim" | "ghosts" | "channels" | "associations" | "secrets";

export const SCAN_MODES: { value: ScanMode; title: string }[] = [
  { value: "all", title: "All Leftovers" },
  { value: "models", title: "Local AI Models" },
  { value: "slim", title: "Slim Candidates" },
  { value: "ghosts", title: "Ghosts & Scattered Files" },
  { value: "channels", title: "Inactive Channels" },
  { value: "associations", title: "Orphaned Associations" },
  { value: "secrets", title: "Secret Audit (Read-only)" },
];

const SCAN_FLAGS: Record<Exclude<ScanMode, "all">, string> = {
  models: "--models",
  slim: "--slim",
  ghosts: "--ghosts",
  channels: "--channels",
  associations: "--associations",
  secrets: "--secrets",
};

const CLEAN_FLAGS: Record<ScanMode, string[]> = {
  all: [],
  models: ["--models"],
  slim: ["--slim"],
  ghosts: ["--ghosts"],
  channels: ["--channels"],
  associations: ["--associations"],
  secrets: ["--include-secrets"],
};

export class SeaOtterError extends Error {
  constructor(
    message: string,
    readonly exitCode?: number,
    readonly stderr?: string,
  ) {
    super(message);
    this.name = "SeaOtterError";
  }
}

export interface RunResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  timedOut: boolean;
}

const ESCAPE_CHAR = String.fromCharCode(27);
export const ANSI_PATTERN = new RegExp(`${ESCAPE_CHAR}\\[[0-9;]*m`, "g");

export function stripAnsi(text: string): string {
  return text.replace(ANSI_PATTERN, "");
}

function isExecutable(path: string): Promise<boolean> {
  return access(path, constants.X_OK).then(
    () => true,
    () => false,
  );
}

function binaryCandidates(): string[] {
  return [
    "/opt/homebrew/bin/sea-otter",
    "/usr/local/bin/sea-otter",
    join(homedir(), ".local/bin/sea-otter"),
  ];
}

function whichSeaOtter(): Promise<string | undefined> {
  return new Promise((resolve) => {
    execFile(
      "/bin/zsh",
      ["-lc", "command -v sea-otter"],
      { timeout: 5000, env: { ...process.env, NO_COLOR: "1" } },
      (error, stdout) => {
        if (error) {
          resolve(undefined);
          return;
        }
        const found = stdout
          .split("\n")
          .map((line) => line.trim())
          .filter(Boolean)
          .pop();
        resolve(found || undefined);
      },
    );
  });
}

let cachedBinary: string | undefined;

export async function resolveBinary(force = false): Promise<string> {
  if (cachedBinary && !force) {
    return cachedBinary;
  }

  const preferences = getPreferenceValues<{ binaryPath?: string }>();
  const configured = preferences.binaryPath?.trim();
  if (configured) {
    if (await isExecutable(configured)) {
      cachedBinary = configured;
      return configured;
    }
    throw new SeaOtterError(
      `The configured sea-otter binary is not executable: ${configured}. Update it in the extension preferences.`,
    );
  }

  for (const candidate of binaryCandidates()) {
    if (await isExecutable(candidate)) {
      cachedBinary = candidate;
      return candidate;
    }
  }

  const found = await whichSeaOtter();
  if (found && (await isExecutable(found))) {
    cachedBinary = found;
    return found;
  }

  throw new SeaOtterError(
    "sea-otter CLI not found. Install it with `brew install yourwayai/tap/sea-otter` or `pip install sea-otter-cli`, then set the binary path in the extension preferences if it lives somewhere else.",
  );
}

export function runSeaOtter(args: string[], timeoutMs = 180_000): Promise<RunResult> {
  return resolveBinary().then(
    (binary) =>
      new Promise<RunResult>((resolve, reject) => {
        execFile(
          binary,
          args,
          {
            timeout: timeoutMs,
            maxBuffer: 32 * 1024 * 1024,
            env: {
              ...process.env,
              NO_COLOR: "1",
              CLICOLOR: "0",
              PYTHONIOENCODING: "utf-8",
              LANG: process.env.LANG || "en_US.UTF-8",
            },
          },
          (error, stdout, stderr) => {
            const err = error as (NodeJS.ErrnoException & { killed?: boolean; signal?: string }) | null;
            if (!err) {
              resolve({ stdout: stripAnsi(stdout), stderr: stripAnsi(stderr), exitCode: 0, timedOut: false });
              return;
            }
            if (err.code === "ENOENT") {
              reject(new SeaOtterError(`sea-otter binary disappeared: ${binary}`));
              return;
            }
            resolve({
              stdout: stripAnsi(stdout),
              stderr: stripAnsi(stderr),
              exitCode: typeof err.code === "number" ? err.code : 1,
              timedOut: Boolean(err.killed),
            });
          },
        );
      }),
  );
}

function failureMessage(result: RunResult, fallback: string): string {
  const text = [result.stderr, result.stdout]
    .map((chunk) => chunk.trim())
    .filter(Boolean)
    .join("\n");
  return text || (result.timedOut ? "sea-otter timed out." : fallback);
}

function parseJson<T>(raw: string, context: string): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    throw new SeaOtterError(`Unexpected output from ${context}. Make sure sea-otter v1.0.0 or newer is installed.`);
  }
}

export async function scanTools(mode: ScanMode): Promise<ToolReport[]> {
  const args = ["scan", "--json"];
  if (mode !== "all") {
    args.push(SCAN_FLAGS[mode]);
  }
  const result = await runSeaOtter(args, 240_000);
  if (result.exitCode !== 0) {
    throw new SeaOtterError(failureMessage(result, "sea-otter scan failed."), result.exitCode, result.stderr);
  }
  return parseJson<ToolReport[]>(result.stdout, "`sea-otter scan --json`");
}

export function buildCleanArgs(toolId: string | undefined, mode: ScanMode, dryRun: boolean): string[] {
  const args = ["clean"];
  if (toolId) {
    args.push(toolId);
  }
  args.push(...CLEAN_FLAGS[mode]);
  args.push(dryRun ? "--dry-run" : "-y");
  return args;
}

export async function cleanTool(toolId: string | undefined, mode: ScanMode): Promise<RunResult> {
  return runSeaOtter(buildCleanArgs(toolId, mode, false), 300_000);
}

export async function listSessions(): Promise<CleanSession[]> {
  const result = await runSeaOtter(["rollback", "--list", "--json"], 60_000);
  if (result.exitCode !== 0) {
    throw new SeaOtterError(failureMessage(result, "Could not list cleanup sessions."), result.exitCode, result.stderr);
  }
  const trimmed = result.stdout.trim();
  if (!trimmed) {
    return [];
  }
  return parseJson<CleanSession[]>(trimmed, "`sea-otter rollback --list --json`");
}

export function buildRollbackArgs(sessionId: string, dryRun: boolean): string[] {
  return ["rollback", sessionId, "--json", dryRun ? "--dry-run" : "-y"];
}

export async function rollbackSession(sessionId: string, dryRun: boolean): Promise<RollbackReport> {
  const result = await runSeaOtter(buildRollbackArgs(sessionId, dryRun), 180_000);
  const trimmed = result.stdout.trim();
  if (!trimmed) {
    throw new SeaOtterError(failureMessage(result, "Rollback failed."), result.exitCode, result.stderr);
  }
  const report = parseJson<RollbackReport>(trimmed, "`sea-otter rollback --json`");
  if (result.exitCode !== 0 && report.success !== false) {
    report.success = false;
    report.error = report.error || failureMessage(result, "Rollback failed.");
  }
  return report;
}

/** Pick the most meaningful line from human-readable CLI output for a toast. */
export function summarizeCliOutput(result: RunResult): string {
  const lines = result.stdout
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !/^[═─]+$/.test(line));

  const preferred =
    lines.find((line) => /清理完成|回滚完成|没有可清理的目标项|已取消/.test(line)) ||
    lines.find((line) => /预计释放空间/.test(line));
  const picked = preferred || lines[lines.length - 1] || (result.stderr || "").trim().split("\n").pop() || "";
  return picked.replace(/^[^\p{L}\p{N}]+/u, "").slice(0, 180);
}
