# Sea-Otter for Raycast

A [Raycast](https://raycast.com) extension for [Sea-Otter](https://github.com/yourwayai/sea-otter) — the fine-grained cleanup and telemetry audit tool for AI coding IDEs and CLI agents.

It wraps the existing `sea-otter scan --json` / `clean` / `rollback` commands, so the safety matrix, quarantine and lossless rollback behave exactly like the CLI.

## Commands

| Command | What it does |
| --- | --- |
| **Scan AI Tools** | Lists every AI tool / agent with residual files, grouped by *Orphaned leftovers*, *Installed apps* and *Running apps (protected)*. Switch scan modes from the search bar dropdown: All Leftovers, Local AI Models, Slim Candidates, Ghosts & Scattered Files, Inactive Channels, Orphaned Associations, Secret Audit (read-only). |
| **Restore Cleanup Sessions** | Lists quarantine sessions created by previous cleans and restores them losslessly (or previews the restore with a dry run). |

### Actions on a tool

- **Clean Safe Leftovers** — runs `sea-otter clean <tool> -y` (L1/L2 targets without secrets; L3 in-use and credential-bearing targets stay protected).
- **Slim Clean (Keep Core Data)** — `sea-otter clean <tool> --slim -y` in Slim mode, or the matching `--models` / `--ghosts` / `--channels` / `--associations` mode for the selected scan mode.
- **Preview Clean (Dry Run)** — runs the same command with `--dry-run` and shows the raw CLI report without touching the disk.
- **View Targets** — drills into every target with its risk level (`L1`–`L4`), size, badges (model weights, secrets, ghost, channel, association, prunable) and safety reason; copy path, reveal in Finder, inspect secret findings.
- **Copy Tool ID / Report JSON / Open Homepage** — handy for scripting and issue reports.

### Actions on a cleanup session

- **Restore Session** — `sea-otter rollback <session_id> -y` (never overwrites existing files at the original path).
- **Preview Restore (Dry Run)** — `sea-otter rollback <session_id> --dry-run --json`.
- **View Session Items** — table of original paths, sizes and restore state.
- **Show Quarantine Folder in Finder**, **Copy Session ID**, **Copy Rollback Command**.

## Requirements

- macOS with [Raycast](https://raycast.com) installed.
- The `sea-otter` CLI, version **1.0.0 or newer**:

```bash
brew install yourwayai/tap/sea-otter
# or
pip install sea-otter-cli
```

The extension looks for the binary in `/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/bin` and your login shell `PATH`. If your binary lives somewhere else, set **Sea-Otter Binary Path** in the extension preferences.

## Development

```bash
cd raycast
npm install
npm run dev      # imports the extension into Raycast in development mode
```

Other scripts:

```bash
npm run typecheck   # tsc --noEmit
npx eslint src      # lint (same config as the Raycast Store)
npm run build       # ray build -e dist
```

Project layout:

```
src/
  scan.tsx                 # "Scan AI Tools" command
  restore.tsx              # "Restore Cleanup Sessions" command
  components/
    PreviewOutput.tsx      # renders --dry-run output in a Detail view
  lib/
    cli.ts                 # binary discovery + spawn wrapper around the CLI
    selection.ts           # mirrors select_clean_candidates for confirm estimates
    format.ts              # sizes, risk/status badges, labels
    types.ts               # JSON shapes emitted by sea-otter --json
```

## Publishing to the Raycast Store

1. Take screenshots of both commands and place them in `metadata/` (e.g. `metadata/sea-otter-1.png`).
2. Copy this folder to `extensions/sea-otter` in a fork of [`raycast/extensions`](https://github.com/raycast/extensions).
3. Open a pull request. Raycast's bot validates the manifest, lint and build.

Make sure the `author` field in `package.json` matches your Raycast username before submitting.

## 中文简介

Sea-Otter 的 Raycast 扩展，复用 `sea-otter scan --json` / `clean` / `rollback`：

- **Scan AI Tools**：按状态分组展示各 AI 工具的残留占用，支持全部 / 本地模型 / 安全减负 / 幽灵文件 / 停用通道 / 孤儿关联 / 敏感凭据七种扫描模式；支持预览（`--dry-run`）、清理、查看目标详情（风险等级、徽标、安全原因）。
- **Restore Cleanup Sessions**：列出隔离会话，一键无损回滚或预览回滚。

所有清理都会进入废纸篓隔离区，可在 Raycast 中直接回滚；L3 在用目标与含凭据目标默认受保护。
